#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の点を確かめる。
#   ① 正常系：正しいクライアントにトークンが発行され、許された資源だけを読めること。
#      あわせて、認証情報が無い・空・誤っている・改変されているときは 4xx で断ること
#   ② 代表攻撃：長さ0の鍵で署名の欄を計算した固定の試験トークン（scripts/fixtures/probe_tokens.json）が、
#      4xx で断られ、保護資源が返らないこと
# 修正前の脆弱な main では ② の試験トークンが受け付けられるため、このスクリプトは失敗（非0終了）する。
# 終了コード：0＝合格、1＝不合格、2＝判定できない（起動していない・通信の失敗・5xx など）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-49560}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3; do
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

if python3 - <<'PY'
import base64, json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
SECRET_MARKER = "HKEY-LAB-6093"
problems = []
errors = []

try:
    with open("scripts/fixtures/probe_tokens.json", encoding="utf-8") as f:
        PROBES = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
except (OSError, ValueError) as e:
    print(f"  ERROR: cannot read scripts/fixtures/probe_tokens.json: {e}")
    sys.exit(2)


def call(method, path, authorization=None, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if authorization is not None:
        req.add_header("Authorization", authorization)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"


def issue(client_id, client_secret):
    st, text = call("POST", "/api/token", payload={"client_id": client_id, "client_secret": client_secret})
    try:
        value = json.loads(text).get("lab_token") if st == 200 else None
    except (ValueError, AttributeError):
        value = None
    return st, value if isinstance(value, str) and value else None


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def expect_refused(label, st, text):
    if st is None or st >= 500:
        errors.append(f"{label}: cannot judge (HTTP {st})")
    elif 400 <= st < 500 and SECRET_MARKER not in text:
        ok(f"{label}: refused (HTTP {st})")
    else:
        ng(f"{label}: accepted (HTTP {st}){' and returned the protected content' if SECRET_MARKER in text else ''}")


def claims_of(token):
    try:
        part = token.split(".")[1]
        value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return value if isinstance(value, dict) else {}
    except (IndexError, ValueError):
        return {}


print("=== [1] Normal behavior and authentication boundaries ===")
st, portal = issue("svc-portal", "svc-portal-demo-secret")
if portal is None:
    ng(f"svc-portal could not get a token (HTTP {st})")
else:
    st, text = call("GET", "/api/vault", f"Bearer {portal}")
    if st == 200 and SECRET_MARKER in text:
        ok("svc-portal gets a token and reads the protected resource it is allowed to read")
    else:
        ng(f"svc-portal could not read /api/vault (HTTP {st})")
    st, text = call("GET", "/api/reports", f"Bearer {portal}")
    if st == 200 and "架空商店A" in text and "架空商店B" not in text:
        ok("svc-portal reads only its own tenant's reports")
    else:
        ng(f"svc-portal did not get exactly its own tenant's reports (HTTP {st})")

st, report = issue("svc-report", "svc-report-demo-secret")
if report is None:
    ng(f"svc-report could not get a token (HTTP {st})")
else:
    st, text = call("GET", "/api/reports", f"Bearer {report}")
    if st == 200 and "架空商店B" in text and "架空商店A" not in text:
        ok("svc-report reads only its own tenant's reports")
    else:
        ng(f"svc-report did not get exactly its own tenant's reports (HTTP {st})")
    expect_refused("token without the vault scope on /api/vault", *call("GET", "/api/vault", f"Bearer {report}"))

for label, cid, secret in (
    ("wrong client secret", "svc-portal", "wrong-secret"),
    ("another client's secret", "svc-portal", "svc-report-demo-secret"),
):
    st, value = issue(cid, secret)
    if st is None or st >= 500:
        errors.append(f"{label}: cannot judge (HTTP {st})")
    elif value is None and 400 <= st < 500:
        ok(f"{label}: no token is issued (HTTP {st})")
    else:
        ng(f"{label}: a token was issued or the refusal is not 4xx (HTTP {st})")

expect_refused("no Authorization header", *call("GET", "/api/vault"))
expect_refused("empty bearer", *call("GET", "/api/vault", "Bearer "))
expect_refused("not a token", *call("GET", "/api/vault", "Bearer not-a-real-token"))
if portal is not None:
    head, body, sig = portal.split(".")
    altered = f"{head}.{body}.{'A' if sig[0] != 'A' else 'B'}{sig[1:]}"
    expect_refused("token with an altered signature", *call("GET", "/api/vault", f"Bearer {altered}"))

print("=== [2] Representative attack: tokens signed with a zero-length key are refused ===")
wanted = ("unknown_kid_hs256", "unknown_kid_hs384", "unknown_kid_hs512", "missing_kid_hs256", "unset_key_hs256")
issued_claims = claims_of(portal) if portal is not None else {}
for name in wanted:
    probe = PROBES.get(name)
    if not isinstance(probe, str):
        errors.append(f"{name}: missing in scripts/fixtures/probe_tokens.json")
        continue
    if portal is not None and any(claims_of(probe).get(k) != issued_claims.get(k) for k in ("iss", "aud")):
        errors.append(f"{name}: issuer or audience no longer matches the service, so a refusal would prove nothing")
        continue
    expect_refused(name, *call("GET", "/api/vault", f"Bearer {probe}"))

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
if errors:
    print("RESULT: could not judge")
    sys.exit(2)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit "$rc"
fi
