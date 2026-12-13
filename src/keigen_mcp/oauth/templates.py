"""HTML templates for the OAuth 2.1 /authorize login and consent form."""

from __future__ import annotations

import html


def render_authorize_page(
    *,
    client_id: str,
    client_name: str | None,
    redirect_uri: str,
    response_type: str,
    code_challenge: str,
    code_challenge_method: str,
    scope: str,
    state: str | None = None,
    resource: str | None = None,
    error: str | None = None,
) -> str:
    """Render the HTML password login & consent form with strict HTML escaping."""
    escaped_client_id = html.escape(client_id, quote=True)
    escaped_client_name = html.escape(client_name or client_id, quote=True)
    escaped_redirect_uri = html.escape(redirect_uri, quote=True)
    escaped_response_type = html.escape(response_type, quote=True)
    escaped_code_challenge = html.escape(code_challenge, quote=True)
    escaped_code_challenge_method = html.escape(code_challenge_method, quote=True)
    escaped_scope = html.escape(scope, quote=True)
    escaped_state = html.escape(state or "", quote=True)
    escaped_resource = html.escape(resource or "", quote=True)

    error_block = ""
    if error:
        escaped_error = html.escape(error, quote=True)
        error_block = f'<div class="error" role="alert">{escaped_error}</div>'

    resource_row = ""
    if resource:
        resource_row = f"<tr><th>Resource</th><td><code>{escaped_resource}</code></td></tr>"

    state_input = (
        f'<input type="hidden" name="state" value="{escaped_state}" />' if state is not None else ""
    )
    resource_input = (
        f'<input type="hidden" name="resource" value="{escaped_resource}" />'
        if resource is not None
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize Keigen MCP Access</title>
  <style>
    :root {{
      color-scheme: light dark;
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }}
    body {{
      margin: 0;
      padding: 2rem 1rem;
      background: #0f172a;
      color: #e2e8f0;
      display: flex;
      justify-content: center;
      align-items: flex-start;
      min-height: 100vh;
    }}
    .card {{
      width: 100%;
      max-width: 480px;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 1.5rem;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.35);
    }}
    h1 {{
      margin: 0 0 0.5rem;
      font-size: 1.25rem;
    }}
    p.subtitle {{
      margin: 0 0 1.25rem;
      color: #94a3b8;
      font-size: 0.92rem;
    }}
    table.details {{
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 1.25rem;
      font-size: 0.88rem;
    }}
    table.details th {{
      text-align: left;
      color: #94a3b8;
      padding: 0.4rem 0.5rem 0.4rem 0;
      vertical-align: top;
      width: 30%;
    }}
    table.details td {{
      padding: 0.4rem 0;
      word-break: break-all;
    }}
    code {{
      background: #0f172a;
      padding: 0.15rem 0.35rem;
      border-radius: 4px;
      font-size: 0.84rem;
    }}
    .error {{
      background: #7f1d1d;
      border: 1px solid #ef4444;
      color: #fecaca;
      padding: 0.75rem;
      border-radius: 8px;
      margin-bottom: 1rem;
      font-size: 0.9rem;
    }}
    label {{
      display: block;
      font-weight: 600;
      margin-bottom: 0.4rem;
      font-size: 0.9rem;
    }}
    input[type="password"] {{
      width: 100%;
      box-sizing: border-box;
      padding: 0.65rem 0.75rem;
      border-radius: 8px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #f8fafc;
      font-size: 1rem;
      margin-bottom: 1rem;
    }}
    button {{
      width: 100%;
      padding: 0.75rem 1rem;
      border: none;
      border-radius: 8px;
      background: #3b82f6;
      color: #ffffff;
      font-weight: 600;
      font-size: 1rem;
      cursor: pointer;
    }}
    button:hover {{
      background: #2563eb;
    }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorize Keigen MCP</h1>
    <p class="subtitle">
      <strong>{escaped_client_name}</strong> is requesting access to your Kleinanzeigen MCP tools.
    </p>
    {error_block}
    <table class="details">
      <tr><th>Client ID</th><td><code>{escaped_client_id}</code></td></tr>
      <tr><th>Redirect URI</th><td><code>{escaped_redirect_uri}</code></td></tr>
      <tr><th>Scope</th><td><code>{escaped_scope}</code></td></tr>
      {resource_row}
    </table>
    <form method="post" action="/authorize">
      <input type="hidden" name="response_type" value="{escaped_response_type}" />
      <input type="hidden" name="client_id" value="{escaped_client_id}" />
      <input type="hidden" name="redirect_uri" value="{escaped_redirect_uri}" />
      <input type="hidden" name="code_challenge" value="{escaped_code_challenge}" />
      <input type="hidden" name="code_challenge_method" value="{escaped_code_challenge_method}" />
      <input type="hidden" name="scope" value="{escaped_scope}" />
      {state_input}
      {resource_input}
      <label for="password">Server Password</label>
      <input
        id="password"
        name="password"
        type="password"
        autocomplete="current-password"
        required
        autofocus
      />
      <button type="submit">Approve &amp; Continue</button>
    </form>
  </main>
</body>
</html>
"""


def render_oauth_error_page(*, error: str, description: str) -> str:
    """Render an escaped HTML error page for invalid /authorize requests."""
    escaped_error = html.escape(error, quote=True)
    escaped_description = html.escape(description, quote=True)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorization Error</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
      padding: 2rem 1rem;
      display: flex;
      justify-content: center;
    }}
    .card {{
      max-width: 480px;
      width: 100%;
      background: #1e293b;
      border: 1px solid #ef4444;
      border-radius: 12px;
      padding: 1.5rem;
    }}
    h1 {{ margin: 0 0 0.5rem; font-size: 1.2rem; color: #fca5a5; }}
    p {{ margin: 0.5rem 0 0; color: #cbd5e1; }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Authorization Error: {escaped_error}</h1>
    <p>{escaped_description}</p>
  </main>
</body>
</html>
"""
