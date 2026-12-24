#!/usr/bin/env bash
# 脆弱な main で、4つの観点の防御が欠けていることを確かめる（127.0.0.1 の演習環境専用）。
# 試験トークンは scripts/fixtures/probe_tokens.json の固定の値だけを使う（このラボ専用。実在の環境向けの手順は含まない）。
# データベースは読み取りと、取り消すトランザクションの中での確認だけで、状態を変えない（何度でも実行できる）。
# 終了コード：0＝4つとも再現、1＝再現しない（修正した構成ではこうなる）、2＝判定できない（起動していない・通信の失敗など）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49560}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 2
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-tenant-key-lab":
    print("other")
elif d.get("seed") == "tenant-key-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 2
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 2
fi
echo "  ready"

python3 - <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
SECRET_MARKER = "HKEY-LAB-6093"


def stop(code, msg):
    print(msg, file=sys.stderr)
    sys.exit(code)


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        if e.code >= 500:
            stop(2, f"ERROR: {method} {path} returned HTTP {e.code}; cannot judge")
        return e.code, e.read().decode()
    except (urllib.error.URLError, OSError) as e:
        stop(2, f"ERROR: {method} {path} failed: {e}")


def issue(client_id):
    st, text = call("POST", "/api/token", payload={"client_id": client_id, "client_secret": f"{client_id}-demo-secret"})
    return st, json.loads(text).get("lab_token") if st == 200 else None


def sql(statement):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_tokens", "-q", "-t", "-A",
         "-v", "VERBOSITY=verbose", "-v", "ON_ERROR_STOP=1", "-c", statement],
        capture_output=True, text=True,
    )
    return p.returncode, p.stdout.strip(), p.stderr.strip()


with open("scripts/fixtures/probe_tokens.json", encoding="utf-8") as f:
    PROBES = json.load(f)

print("=== [1] Precondition: the normal flow works and unauthenticated access is refused ===")
st, portal = issue("svc-portal")
if portal is None:
    stop(2, f"ERROR: svc-portal could not get a token (HTTP {st}); cannot assess the lab")
st, text = call("GET", "/api/vault", portal)
if st != 200 or SECRET_MARKER not in text:
    stop(2, f"ERROR: the normal token could not read /api/vault (HTTP {st}); cannot assess the lab")
st, _ = call("GET", "/api/vault")
if st != 401:
    stop(2, f"ERROR: expected HTTP 401 without a token, got {st}")
print("  normal token -> 200, no token -> 401")

print("=== [2] Viewpoint 2: an unregistered or missing key id falls back to a zero-length key ===")
for name in ("unknown_kid_hs256", "unknown_kid_hs384", "unknown_kid_hs512", "missing_kid_hs256"):
    st, text = call("GET", "/api/vault", PROBES[name])
    if st != 200 or SECRET_MARKER not in text:
        stop(1, f"NOT REPRODUCED: {name} was refused (HTTP {st}). This is the behavior after a fix.")
    print(f"  {name}: accepted, the fictional protected content was returned")
print("REPRODUCED viewpoint 2: the key lookup does not stop when no key is found")

print("=== [3] Viewpoint 1: a zero-length key is accepted for verifying and for issuing ===")
st, text = call("GET", "/api/vault", PROBES["unset_key_hs256"])
if st != 200 or SECRET_MARKER not in text:
    stop(1, f"NOT REPRODUCED: the token for a registered but unset key was refused (HTTP {st})")
st, newshop = issue("svc-newshop")
if newshop is None:
    stop(1, f"NOT REPRODUCED: no token was issued with the unset key (HTTP {st})")
print("REPRODUCED viewpoint 1: the unset key of tenant-c verifies a token and also issues one")

print("=== [4] Viewpoint 3: the key column defaults to an empty string and accepts it ===")
rc, out, err = sql("SELECT count(*) FROM tenant_keys WHERE status = 'active' AND secret = ''")
if rc != 0 or not out.isdigit():
    stop(2, f"ERROR: could not read tenant_keys: {err[-200:]}")
if int(out) < 1:
    stop(1, "NOT REPRODUCED: no active key row holds an empty value")
rc, out2, err = sql("BEGIN; INSERT INTO tenant_keys (kid, tenant_id) VALUES ('key-repro-check', 'tenant-a'); "
                    "SELECT 'length=' || octet_length(secret) FROM tenant_keys WHERE kid = 'key-repro-check'; ROLLBACK;")
if rc != 0:
    stop(1 if "ERROR:  23" in err else 2, f"NOT REPRODUCED: a key row without a value was refused: {err[:200]}")
if out2 != "length=0":
    stop(1, f"NOT REPRODUCED: a key row without a value was stored as {out2!r}")
print(f"REPRODUCED viewpoint 3: {out} active row(s) hold an empty key; a new row without a value becomes an empty key (rolled back)")

print("=== [5] Viewpoint 4: a key shorter than the hash output is used ===")
st, legacy = issue("svc-legacy")
if legacy is None:
    stop(1, f"NOT REPRODUCED: no token was issued with the short key (HTTP {st})")
st, _ = call("GET", "/api/reports", legacy)
if st != 200:
    stop(1, f"NOT REPRODUCED: the token signed with the short key was refused (HTTP {st})")
rc, out, err = sql("SELECT octet_length(secret) FROM tenant_keys WHERE tenant_id = 'tenant-d' AND status = 'active'")
if rc != 0 or not out.isdigit():
    stop(2, f"ERROR: could not read the key length of tenant-d: {err[-200:]}")
if int(out) >= 32:
    stop(1, f"NOT REPRODUCED: the key of tenant-d is {out} bytes")
print(f"REPRODUCED viewpoint 4: a {out}-byte key (HS256 needs 32 bytes or more) issues and verifies tokens")

print("ALL 4 VIEWPOINTS REPRODUCED")
PY
