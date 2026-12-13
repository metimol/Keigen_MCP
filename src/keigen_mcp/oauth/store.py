"""SQLite persistence for OAuth 2.1 clients, codes, tokens, revocations, and signing keys."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Self


@dataclass(frozen=True)
class OAuthClient:
    """Registered OAuth 2.1 client (DCR or pre-configured manual)."""

    client_id: str
    client_secret_hash: str | None
    client_name: str | None
    redirect_uris: tuple[str, ...]
    token_endpoint_auth_method: str
    grant_types: tuple[str, ...]
    response_types: tuple[str, ...]
    scope: str
    client_id_issued_at: int
    client_secret_expires_at: int = 0
    is_manual: bool = False


@dataclass(frozen=True)
class AuthCodeRecord:
    """Single-use authorization code bound to PKCE challenge and optional resource."""

    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    resource: str | None
    expires_at: float
    used: bool
    created_at: float


@dataclass(frozen=True)
class RefreshTokenRecord:
    """Persisted non-rotating refresh token record."""

    token_hash: str
    client_id: str
    scope: str
    resource: str | None
    expires_at: float
    revoked_at: float | None
    created_at: float
    last_used_at: float | None


class OAuthStore:
    """Thread-safe SQLite-backed store for OAuth 2.1 state."""

    def __init__(self, data_dir: Path | str) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "oauth.db"
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("OAuthStore is closed.")
        return self._conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._require_conn()
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            with conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS oauth_clients (
                        client_id TEXT PRIMARY KEY,
                        client_secret_hash TEXT,
                        client_name TEXT,
                        redirect_uris TEXT NOT NULL,
                        token_endpoint_auth_method TEXT NOT NULL,
                        grant_types TEXT NOT NULL,
                        response_types TEXT NOT NULL,
                        scope TEXT NOT NULL,
                        client_id_issued_at INTEGER NOT NULL,
                        client_secret_expires_at INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS auth_codes (
                        code TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL,
                        redirect_uri TEXT NOT NULL,
                        code_challenge TEXT NOT NULL,
                        code_challenge_method TEXT NOT NULL,
                        scope TEXT NOT NULL,
                        resource TEXT,
                        expires_at REAL NOT NULL,
                        used INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS refresh_tokens (
                        token_hash TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL,
                        scope TEXT NOT NULL,
                        resource TEXT,
                        expires_at REAL NOT NULL,
                        revoked_at REAL,
                        created_at REAL NOT NULL,
                        last_used_at REAL
                    );

                    CREATE TABLE IF NOT EXISTS access_tokens (
                        jti TEXT PRIMARY KEY,
                        client_id TEXT NOT NULL,
                        refresh_token_hash TEXT,
                        scope TEXT NOT NULL,
                        resource TEXT,
                        expires_at REAL NOT NULL,
                        revoked_at REAL,
                        created_at REAL NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_access_tokens_refresh_hash
                        ON access_tokens(refresh_token_hash);
                    """
                )

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def get_or_create_signing_key(self) -> str:
        """Return persisted HS256 signing key, generating a 256-bit key once if absent."""
        with self._lock:
            conn = self._require_conn()
            with conn:
                row = conn.execute("SELECT value FROM meta WHERE key = 'signing_key'").fetchone()
                if row is not None and row["value"]:
                    return str(row["value"])
                generated = secrets.token_urlsafe(32)
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('signing_key', ?)",
                    (generated,),
                )
                return generated

    def create_client(
        self,
        *,
        client_id: str,
        client_secret_hash: str | None,
        client_name: str | None,
        redirect_uris: tuple[str, ...] | list[str],
        token_endpoint_auth_method: str,
        grant_types: tuple[str, ...] | list[str],
        response_types: tuple[str, ...] | list[str],
        scope: str,
        client_id_issued_at: int | None = None,
        client_secret_expires_at: int = 0,
    ) -> OAuthClient:
        """Persist a dynamically registered OAuth client."""
        now = time.time()
        issued_at = int(now) if client_id_issued_at is None else client_id_issued_at
        uris_tuple = tuple(redirect_uris)
        grants_tuple = tuple(grant_types)
        responses_tuple = tuple(response_types)

        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO oauth_clients (
                        client_id,
                        client_secret_hash,
                        client_name,
                        redirect_uris,
                        token_endpoint_auth_method,
                        grant_types,
                        response_types,
                        scope,
                        client_id_issued_at,
                        client_secret_expires_at,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        client_id,
                        client_secret_hash,
                        client_name,
                        json.dumps(list(uris_tuple)),
                        token_endpoint_auth_method,
                        json.dumps(list(grants_tuple)),
                        json.dumps(list(responses_tuple)),
                        scope,
                        issued_at,
                        client_secret_expires_at,
                        now,
                    ),
                )

        return OAuthClient(
            client_id=client_id,
            client_secret_hash=client_secret_hash,
            client_name=client_name,
            redirect_uris=uris_tuple,
            token_endpoint_auth_method=token_endpoint_auth_method,
            grant_types=grants_tuple,
            response_types=responses_tuple,
            scope=scope,
            client_id_issued_at=issued_at,
            client_secret_expires_at=client_secret_expires_at,
            is_manual=False,
        )

    def get_client(self, client_id: str) -> OAuthClient | None:
        """Fetch a persisted DCR client by client_id."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if row is None:
            return None
        return OAuthClient(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            client_name=row["client_name"],
            redirect_uris=tuple(json.loads(row["redirect_uris"])),
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            grant_types=tuple(json.loads(row["grant_types"])),
            response_types=tuple(json.loads(row["response_types"])),
            scope=row["scope"],
            client_id_issued_at=int(row["client_id_issued_at"]),
            client_secret_expires_at=int(row["client_secret_expires_at"]),
            is_manual=False,
        )

    def create_auth_code(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        resource: str | None,
        expires_at: float,
        now: float | None = None,
    ) -> AuthCodeRecord:
        """Persist a single-use authorization code."""
        created = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO auth_codes (
                        code,
                        client_id,
                        redirect_uri,
                        code_challenge,
                        code_challenge_method,
                        scope,
                        resource,
                        expires_at,
                        used,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        code,
                        client_id,
                        redirect_uri,
                        code_challenge,
                        code_challenge_method,
                        scope,
                        resource,
                        expires_at,
                        created,
                    ),
                )
        return AuthCodeRecord(
            code=code,
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            resource=resource,
            expires_at=expires_at,
            used=False,
            created_at=created,
        )

    def consume_auth_code(
        self,
        *,
        code: str,
        client_id: str,
        now: float | None = None,
    ) -> AuthCodeRecord | None:
        """Atomically mark an unused, unexpired authorization code as used."""
        current = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                row = conn.execute(
                    """
                    SELECT * FROM auth_codes
                    WHERE code = ? AND client_id = ? AND used = 0 AND expires_at > ?
                    """,
                    (code, client_id, current),
                ).fetchone()
                if row is None:
                    return None
                cur = conn.execute(
                    """
                    UPDATE auth_codes
                    SET used = 1
                    WHERE code = ? AND client_id = ? AND used = 0 AND expires_at > ?
                    """,
                    (code, client_id, current),
                )
                if cur.rowcount != 1:
                    return None
        return AuthCodeRecord(
            code=row["code"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            code_challenge=row["code_challenge"],
            code_challenge_method=row["code_challenge_method"],
            scope=row["scope"],
            resource=row["resource"],
            expires_at=float(row["expires_at"]),
            used=True,
            created_at=float(row["created_at"]),
        )

    def create_refresh_token(
        self,
        *,
        token_hash: str,
        client_id: str,
        scope: str,
        resource: str | None,
        expires_at: float,
        now: float | None = None,
    ) -> RefreshTokenRecord:
        """Persist a hashed refresh token."""
        created = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO refresh_tokens (
                        token_hash,
                        client_id,
                        scope,
                        resource,
                        expires_at,
                        revoked_at,
                        created_at,
                        last_used_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, NULL)
                    """,
                    (token_hash, client_id, scope, resource, expires_at, created),
                )
        return RefreshTokenRecord(
            token_hash=token_hash,
            client_id=client_id,
            scope=scope,
            resource=resource,
            expires_at=expires_at,
            revoked_at=None,
            created_at=created,
            last_used_at=None,
        )

    def get_refresh_token(self, token_hash: str) -> RefreshTokenRecord | None:
        """Look up a refresh token record by its SHA-256 hex digest."""
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT * FROM refresh_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_refresh_token(row)

    def extend_refresh_token(
        self,
        *,
        token_hash: str,
        client_id: str,
        new_expires_at: float,
        now: float | None = None,
    ) -> RefreshTokenRecord | None:
        """Extend the expiry of an active refresh token without rotating it."""
        current = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                cur = conn.execute(
                    """
                    UPDATE refresh_tokens
                    SET expires_at = ?, last_used_at = ?
                    WHERE token_hash = ?
                      AND client_id = ?
                      AND revoked_at IS NULL
                      AND expires_at > ?
                    """,
                    (new_expires_at, current, token_hash, client_id, current),
                )
                if cur.rowcount != 1:
                    return None
                row = conn.execute(
                    "SELECT * FROM refresh_tokens WHERE token_hash = ?",
                    (token_hash,),
                ).fetchone()
        return None if row is None else self._row_to_refresh_token(row)

    def create_access_token(
        self,
        *,
        jti: str,
        client_id: str,
        refresh_token_hash: str | None,
        scope: str,
        resource: str | None,
        expires_at: float,
        now: float | None = None,
    ) -> None:
        """Record an issued access token jti for revocation and audit checks."""
        created = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                conn.execute(
                    """
                    INSERT INTO access_tokens (
                        jti,
                        client_id,
                        refresh_token_hash,
                        scope,
                        resource,
                        expires_at,
                        revoked_at,
                        created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        jti,
                        client_id,
                        refresh_token_hash,
                        scope,
                        resource,
                        expires_at,
                        created,
                    ),
                )

    def is_access_token_active(self, jti: str, now: float | None = None) -> bool:
        """Return True iff access token jti exists, is unexpired, and is not revoked."""
        current = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            row = conn.execute(
                """
                SELECT
                    a.expires_at AS a_expires_at,
                    a.revoked_at AS a_revoked_at,
                    a.refresh_token_hash AS refresh_token_hash,
                    r.revoked_at AS r_revoked_at
                FROM access_tokens a
                LEFT JOIN refresh_tokens r ON a.refresh_token_hash = r.token_hash
                WHERE a.jti = ?
                """,
                (jti,),
            ).fetchone()
        if row is None:
            return False
        if row["a_revoked_at"] is not None:
            return False
        if float(row["a_expires_at"]) <= current:
            return False
        return not (row["refresh_token_hash"] is not None and row["r_revoked_at"] is not None)

    def revoke_access_token(
        self,
        *,
        jti: str,
        client_id: str,
        now: float | None = None,
    ) -> bool:
        """Revoke a single access token owned by client_id."""
        current = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                cur = conn.execute(
                    """
                    UPDATE access_tokens
                    SET revoked_at = COALESCE(revoked_at, ?)
                    WHERE jti = ? AND client_id = ?
                    """,
                    (current, jti, client_id),
                )
        return cur.rowcount > 0

    def revoke_refresh_token(
        self,
        *,
        token_hash: str,
        client_id: str,
        now: float | None = None,
    ) -> bool:
        """Revoke a refresh token and all access tokens issued under it."""
        current = time.time() if now is None else now
        with self._lock:
            conn = self._require_conn()
            with conn:
                cur_refresh = conn.execute(
                    """
                    UPDATE refresh_tokens
                    SET revoked_at = COALESCE(revoked_at, ?)
                    WHERE token_hash = ? AND client_id = ?
                    """,
                    (current, token_hash, client_id),
                )
                cur_access = conn.execute(
                    """
                    UPDATE access_tokens
                    SET revoked_at = COALESCE(revoked_at, ?)
                    WHERE refresh_token_hash = ? AND client_id = ?
                    """,
                    (current, token_hash, client_id),
                )
        return (cur_refresh.rowcount + cur_access.rowcount) > 0

    @staticmethod
    def _row_to_refresh_token(row: sqlite3.Row) -> RefreshTokenRecord:
        return RefreshTokenRecord(
            token_hash=row["token_hash"],
            client_id=row["client_id"],
            scope=row["scope"],
            resource=row["resource"],
            expires_at=float(row["expires_at"]),
            revoked_at=float(row["revoked_at"]) if row["revoked_at"] is not None else None,
            created_at=float(row["created_at"]),
            last_used_at=(float(row["last_used_at"]) if row["last_used_at"] is not None else None),
        )
