"""テナント別の共有鍵でトークンを発行・検証する最小 API（教材用の自作・架空データ）。"""
import hashlib
import hmac
import os
import re
import time

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from jwslib import TokenError, decode_token, encode_token, read_header

DATABASE_URL = os.environ["DATABASE_URL"]
DEMO_SECRET_FILE = os.environ.get("DEMO_SECRET_FILE", "/app/data/demo_secret.txt")
ISSUER = "https://issuer.lab.example.invalid"
AUDIENCE = "lab-resource-api"
TOKEN_TTL_SECONDS = 600
_IDENTIFIER = re.compile(r"[A-Za-z0-9._-]{1,80}")

app = FastAPI(title="tenant key lab", docs_url=None, redoc_url=None, openapi_url=None)


def fetch_all(sql: str, params: tuple = ()) -> list[dict]:
    with psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=3) as conn:
        return conn.execute(sql, params).fetchall()


def fetch_one(sql: str, params: tuple = ()) -> dict | None:
    rows = fetch_all(sql, params)
    return rows[0] if rows else None


def resolve_key(kid: str | None) -> str:
    """鍵の識別子（kid）から、署名の検証・発行に使う鍵を返す。"""
    row = fetch_one("SELECT secret FROM tenant_keys WHERE kid = %s AND status = 'active'", (kid,))
    if row is None:
        return os.environ.get("FALLBACK_TENANT_KEY", "")
    return row["secret"]


def key_owner(kid: str | None) -> str | None:
    row = fetch_one("SELECT tenant_id FROM tenant_keys WHERE kid = %s", (kid,))
    return row["tenant_id"] if row else None


def check_claims(claims: dict) -> None:
    exp = claims.get("exp")
    if claims.get("iss") != ISSUER or claims.get("aud") != AUDIENCE:
        raise TokenError("wrong issuer or audience")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= time.time():
        raise TokenError("expired")
    for name in ("sub", "tenant"):
        if not isinstance(claims.get(name), str) or not _IDENTIFIER.fullmatch(claims[name]):
            raise TokenError(f"invalid {name}")
    if not isinstance(claims.get("scope"), str):
        raise TokenError("invalid scope")


def authenticate(authorization: str | None, required_scope: str) -> dict:
    scheme, _, token = (authorization or "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "bearer token required")
    try:
        kid = read_header(token).get("kid")
        if kid is not None and not (isinstance(kid, str) and _IDENTIFIER.fullmatch(kid)):
            raise TokenError("invalid kid")
        claims = decode_token(token, resolve_key(kid))
        check_claims(claims)
    except ValueError as exc:
        raise HTTPException(401, "invalid token") from exc
    owner = key_owner(kid)
    if owner is not None and owner != claims["tenant"]:
        raise HTTPException(403, "key does not belong to this tenant")
    if required_scope not in claims["scope"].split():
        raise HTTPException(403, "insufficient scope")
    return claims


class TokenRequest(BaseModel):
    client_id: str = Field(pattern=r"^[A-Za-z0-9._-]{1,80}$")
    client_secret: str = Field(min_length=1, max_length=200)


@app.get("/ready")
def ready():
    row = fetch_one("SELECT seed FROM lab_meta")
    return {"service": "jusnity-tenant-key-lab", "seed": row["seed"] if row else None}


@app.post("/api/token")
def issue_token(req: TokenRequest):
    client = fetch_one("SELECT secret_sha256, tenant_id, scopes FROM clients WHERE client_id = %s", (req.client_id,))
    presented = hashlib.sha256(req.client_secret.encode("utf-8")).hexdigest()
    if client is None or not hmac.compare_digest(client["secret_sha256"], presented):
        raise HTTPException(401, "invalid client")
    key_row = fetch_one(
        "SELECT kid, alg FROM tenant_keys WHERE tenant_id = %s ORDER BY created_at DESC, kid DESC LIMIT 1",
        (client["tenant_id"],),
    )
    if key_row is None:
        raise HTTPException(409, "signing key is not available")
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": req.client_id,
        "tenant": client["tenant_id"],
        "scope": client["scopes"],
        "iat": now,
        "exp": now + TOKEN_TTL_SECONDS,
    }
    header = {"alg": key_row["alg"], "typ": "JWT", "kid": key_row["kid"]}
    try:
        lab_token = encode_token(header, claims, resolve_key(key_row["kid"]))
    except ValueError as exc:
        raise HTTPException(409, "signing key is not available") from exc
    return {"lab_token": lab_token, "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS}


@app.get("/api/reports")
def list_reports(authorization: str | None = Header(default=None)):
    claims = authenticate(authorization, "reports:read")
    rows = fetch_all("SELECT id, title FROM reports WHERE tenant_id = %s ORDER BY id", (claims["tenant"],))
    return {"tenant": claims["tenant"], "reports": rows}


@app.get("/api/vault")
def read_vault(authorization: str | None = Header(default=None)):
    claims = authenticate(authorization, "vault:read")
    with open(DEMO_SECRET_FILE, encoding="utf-8") as f:
        return {"sub": claims["sub"], "tenant": claims["tenant"], "content": f.read().strip()}
