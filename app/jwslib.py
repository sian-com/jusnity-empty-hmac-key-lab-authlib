"""共有鍵（HMAC）で署名するトークンの最小ライブラリ（教材用の自作。外部の製品のコードは含まない）。

encode_token(header, claims, key) … 署名してトークンを作る
decode_token(token, key)          … 署名を確かめてクレームを返す
read_header(token)                … 署名を確かめる前にヘッダーだけを読む（鍵を選ぶため）
"""
import base64
import hashlib
import hmac
import json
import re

HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
MAX_TOKEN_CHARS = 4096
_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")


class TokenError(ValueError):
    """トークンまたは鍵を扱えない。"""


def import_key(raw) -> bytes:
    """鍵の素材（バイト列か文字列）を HMAC の鍵に変換する。"""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not isinstance(raw, bytes):
        raise TokenError("key material must be bytes or str")
    return raw


def _mac(alg: str, key, signing_input: bytes) -> bytes:
    material = import_key(key)
    return hmac.new(material, signing_input, HASHES[alg]).digest()


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(segment: str) -> bytes:
    if not _SEGMENT.fullmatch(segment):
        raise TokenError("malformed segment")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _load_object(segment: str) -> dict:
    try:
        value = json.loads(_b64decode(segment))
    except (ValueError, RecursionError) as exc:
        raise TokenError("malformed segment") from exc
    if not isinstance(value, dict):
        raise TokenError("segment must be a JSON object")
    return value


def _split(token: str) -> list[str]:
    parts = token.split(".") if len(token) <= MAX_TOKEN_CHARS else []
    if len(parts) != 3:
        raise TokenError("malformed token")
    return parts


def _algorithm(header: dict) -> str:
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in HASHES:
        raise TokenError("unsupported alg")
    return alg


def read_header(token: str) -> dict:
    header = _load_object(_split(token)[0])
    _algorithm(header)
    return header


def encode_token(header: dict, claims: dict, key) -> str:
    alg = _algorithm(header)
    body = ".".join(_b64encode(json.dumps(part, separators=(",", ":")).encode("utf-8")) for part in (header, claims))
    return body + "." + _b64encode(_mac(alg, key, body.encode("ascii")))


def decode_token(token: str, key) -> dict:
    head, payload, signature = _split(token)
    alg = _algorithm(_load_object(head))
    expected = _mac(alg, key, f"{head}.{payload}".encode("ascii"))
    if not hmac.compare_digest(expected, _b64decode(signature)):
        raise TokenError("signature mismatch")
    return _load_object(payload)
