#!/usr/bin/env bash
# solution ブランチで、4つの層の修正がそれぞれ効いていること（と正常な操作が壊れていないこと）を確かめる。
# 各層は別々に検査する。どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24180}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-lab-d177-shop"
ADMIN_PASS="demo_admin_pass_change_me"
WRONG_PASS="wrong-pass-$(date +%s)-$RANDOM"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# status <out-file> <curl args...> : HTTP ステータスだけを返す（接続できなければ 000）
status() {
  local out="$1"
  shift
  curl -s -o "$out" -w '%{http_code}' -m 5 "$@" || true
}

expect_json() {
  # expect_json <file> <expected-json>
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: response is not JSON ({e})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got} != {want}")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("products_seeded")==3 else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(docker compose exec -T db psql -U postgres -d lab_shop -t -A -c "SELECT coalesce(max(log_id), 0) FROM admin_audit_logs;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read admin_audit_logs max(log_id) (got '${start_max_id}')"

echo "=== [1] Layer 1 (admin auth): forged headers / no token / bad token / wrong password are rejected; real login works ==="
# 偽のヘッダー（3通り）
for spec in "admin|" "ADMIN|1" "admin|bearer-empty"; do
  role="${spec%%|*}"
  extra="${spec#*|}"
  args=(-H "X-Staff-Role: ${role}")
  [[ "$extra" == "1" ]] && args+=(-H "X-Staff-Id: 1")
  [[ "$extra" == "bearer-empty" ]] && args+=(-H "Authorization: Bearer ")
  code="$(status "$TMP_DIR/forged.json" "${args[@]}" "${BASE_URL}/admin/api/customers")"
  [[ "$code" == "401" ]] || fail "forged header (${spec}) expected 401, got ${code}"
  expect_json "$TMP_DIR/forged.json" '{"detail": "authentication_required"}'
done
# トークンなし・無効なトークン
code="$(status "$TMP_DIR/e.json" "${BASE_URL}/admin/api/customers")"
[[ "$code" == "401" ]] || fail "no token expected 401, got ${code}"
expect_json "$TMP_DIR/e.json" '{"detail": "authentication_required"}'
code="$(status "$TMP_DIR/e.json" -H "Authorization: Bearer invalid_token_xyz" "${BASE_URL}/admin/api/customers")"
[[ "$code" == "401" ]] || fail "invalid token expected 401, got ${code}"
expect_json "$TMP_DIR/e.json" '{"detail": "authentication_required"}'
put_body="$(python3 -c 'import json; print(json.dumps({"value": "<p>x</p>"}))')"
code="$(status "$TMP_DIR/e.json" -X PUT -H "Authorization: Bearer invalid_token_xyz" -H "Content-Type: application/json" --data "$put_body" "${BASE_URL}/admin/api/settings/footer_html")"
[[ "$code" == "401" ]] || fail "invalid token on settings update expected 401, got ${code}"
# ゲートウェイを通らず api に直接送っても、偽のヘッダーは通らない（アプリ自身の判定と X-Real-IP 偽装耐性を確かめる）
direct_code="$(docker compose exec -T api python3 -c '
import urllib.request, urllib.error
req = urllib.request.Request("http://127.0.0.1:8000/admin/api/customers", headers={"X-Staff-Role": "admin", "X-Real-IP": "203.0.113.99"})
try:
    print(urllib.request.urlopen(req, timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)
')"
[[ "$direct_code" == "401" ]] || fail "forged header sent directly to api expected 401, got '${direct_code}'"
# 不正な JSON によるログイン要求（400 かつ監査ログに記録される）
code="$(status "$TMP_DIR/e.json" -X POST -H "Content-Type: application/json" --data '{bad' "${BASE_URL}/admin/api/login")"
[[ "$code" == "400" ]] || fail "malformed login JSON expected 400, got ${code}"
expect_json "$TMP_DIR/e.json" '{"detail": "invalid_request"}'
# 誤ったパスワード
wrong_body="$(python3 -c 'import json,sys; print(json.dumps({"login_id": "demo_admin", "password": sys.argv[1]}))' "$WRONG_PASS")"
code="$(status "$TMP_DIR/e.json" -X POST -H "Content-Type: application/json" --data "$wrong_body" "${BASE_URL}/admin/api/login")"
[[ "$code" == "401" ]] || fail "wrong password expected 401, got ${code}"
expect_json "$TMP_DIR/e.json" '{"detail": "invalid_credentials"}'
# 正しいログイン → 顧客一覧
login_body="$(python3 -c 'import json,sys; print(json.dumps({"login_id": "demo_admin", "password": sys.argv[1]}))' "$ADMIN_PASS")"
code="$(status "$TMP_DIR/login.json" -X POST -H "Content-Type: application/json" --data "$login_body" "${BASE_URL}/admin/api/login")"
[[ "$code" == "200" ]] || fail "legitimate login expected 200, got ${code}"
TOKEN="$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1])).get("token",""); print(t if isinstance(t,str) else "")' "$TMP_DIR/login.json")"
[[ ${#TOKEN} -ge 32 ]] || fail "login did not return a session token"
code="$(status "$TMP_DIR/customers.json" -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/admin/api/customers")"
[[ "$code" == "200" ]] || fail "authenticated customers list expected 200, got ${code}"
python3 - "$TMP_DIR/customers.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
names = [r.get("full_name") for r in d.get("customers") or []]
if d.get("count") != 3 or names != ["山田 太郎", "佐藤 花子", "鈴木 一郎"]:
    sys.exit(f"FAIL: authenticated admin should still see 3 customers, got {names}")
PY
for p in /openapi.json /docs /redoc; do
  code="$(status /dev/null "${BASE_URL}${p}")"
  [[ "$code" == "404" ]] || fail "expected ${p} to return 404, got ${code}"
done
echo "PASS [1]: 3 forged-header variants, missing/invalid token (gateway and direct), wrong password -> 401; real login -> 200 with 3 customers; API docs 404."

echo "=== [2] Layer 2 (checkout integrity): admin-editable HTML never reaches /checkout; strict CSP; storefront escapes it ==="
check_payload() {
  # check_payload <marker> <payload> <raw-regex>
  local marker="$1" payload="$2" raw_re="$3" body code
  body="$(python3 -c 'import json,sys; print(json.dumps({"value": sys.argv[1]}))' "$payload")"
  code="$(status "$TMP_DIR/put.json" -X PUT -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" --data "$body" "${BASE_URL}/admin/api/settings/footer_html")"
  [[ "$code" == "200" ]] || fail "authenticated settings update expected 200, got ${code}"
  code="$(curl -s -D "$TMP_DIR/co_hdr.txt" -o "$TMP_DIR/co.html" -w '%{http_code}' -m 5 "${BASE_URL}/checkout" || true)"
  [[ "$code" == "200" ]] || fail "/checkout expected 200, got ${code}"
  code="$(curl -s -D "$TMP_DIR/top_hdr.txt" -o "$TMP_DIR/top.html" -w '%{http_code}' -m 5 "${BASE_URL}/" || true)"
  [[ "$code" == "200" ]] || fail "/ expected 200, got ${code}"
  python3 - "$TMP_DIR/co_hdr.txt" "$TMP_DIR/co.html" "$TMP_DIR/top_hdr.txt" "$TMP_DIR/top.html" "$marker" "$raw_re" <<'PY'
import pathlib, re, sys
co_hdr, co, top_hdr, top = (pathlib.Path(p).read_text(encoding="utf-8") for p in sys.argv[1:5])
marker, raw_re = sys.argv[5], sys.argv[6]

def csp(hdr_text):
    vals = [l.split(":", 1)[1].strip() for l in hdr_text.splitlines() if l.lower().startswith("content-security-policy:")]
    if len(vals) != 1:
        sys.exit(f"FAIL: expected exactly one Content-Security-Policy header, got {vals}")
    d = {}
    for part in vals[0].split(";"):
        toks = part.split()
        if toks:
            d[toks[0].lower()] = toks[1:]
    return vals[0], d

raw, d = csp(co_hdr)
if "'unsafe-inline'" in raw or "'unsafe-eval'" in raw or "*" in raw:
    sys.exit(f"FAIL: checkout CSP allows inline/eval/wildcard: {raw}")
for k in ("default-src", "script-src", "connect-src", "form-action"):
    if d.get(k) != ["'self'"]:
        sys.exit(f"FAIL: checkout CSP {k} must be exactly 'self', got {d.get(k)}")
if d.get("frame-ancestors") != ["'none'"]:
    sys.exit(f"FAIL: checkout CSP frame-ancestors must be 'none', got {d.get('frame-ancestors')}")
top_raw, top_d = csp(top_hdr)
if "'unsafe-inline'" in top_raw or "'unsafe-eval'" in top_raw or "*" in top_raw:
    sys.exit(f"FAIL: storefront CSP allows inline/eval/wildcard: {top_raw}")
for k in ("default-src", "script-src", "connect-src", "form-action"):
    if top_d.get(k) != ["'self'"]:
        sys.exit(f"FAIL: storefront CSP {k} must be exactly 'self', got {top_d.get(k)}")
if top_d.get("frame-ancestors") != ["'none'"]:
    sys.exit(f"FAIL: storefront CSP frame-ancestors must be 'none', got {top_d.get('frame-ancestors')}")

if "カード番号" not in co or 'id="card-form"' not in co or 'action="/checkout/complete"' not in co:
    sys.exit("FAIL: checkout card form is broken")
if '<script src="/static/checkout.js"></script>' not in co:
    sys.exit("FAIL: checkout helper script must be loaded from /static/checkout.js")
if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", co, re.I):
    sys.exit("FAIL: checkout page still contains an inline <script>")
if marker in co:
    sys.exit("FAIL: admin-editable footer value reached /checkout")
if re.search(raw_re, top, re.I):
    sys.exit("FAIL: storefront renders admin-editable HTML raw")
if marker not in top or "&lt;" not in top:
    sys.exit("FAIL: storefront should still show the footer value as escaped text")
PY
}
m1="lab-skim-$(date +%s)-$RANDOM"
check_payload "$m1" "<script data-lab-marker=\"${m1}\">/* lab marker */</script>" "<script[^>]*data-lab-marker"
m2="lab-img-$(date +%s)-$RANDOM"
check_payload "$m2" "<img data-lab-marker=\"${m2}\" src=\"x\" onerror=\"void 0\">" "<img[^>]*data-lab-marker"
# 不正な型の設定更新は 400 で拒否され監査ログに記録される
code="$(status "$TMP_DIR/e.json" -X PUT -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" --data '{"value": 123}' "${BASE_URL}/admin/api/settings/footer_html")"
[[ "$code" == "400" ]] || fail "invalid settings value type expected 400, got ${code}"
expect_json "$TMP_DIR/e.json" '{"detail": "invalid_request"}'
# 検証後に footer_html を初期値へ戻す
restore_body="$(python3 -c 'import json; print(json.dumps({"value": "<p class=\"notice\">Lab Demo Shop は架空の教材用サイトです。</p>"}))')"
code="$(status "$TMP_DIR/put.json" -X PUT -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" --data "$restore_body" "${BASE_URL}/admin/api/settings/footer_html")"
[[ "$code" == "200" ]] || fail "restoring footer_html expected 200, got ${code}"
js_ct="$(curl -fsS -m 5 -o "$TMP_DIR/co.js" -w '%{content_type}' "${BASE_URL}/static/checkout.js")"
[[ "$js_ct" == application/javascript* ]] || fail "/static/checkout.js content-type is '${js_ct}'"
grep -q 'card-number' "$TMP_DIR/co.js" || fail "/static/checkout.js does not contain the card-number helper"
echo "PASS [2]: <script>/<img onerror> footer values never reach /checkout, CSP is self-only without inline, storefront escapes them."

echo "=== [3] Layer 3 (privilege separation): no published backend ports, non-root app, least-privilege DB role, no card table via admin ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not find api/db/gateway containers of this project"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api, db, gw, port = sys.argv[1:5]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True))
for name, cid in (("api", api), ("db", db)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} has published host ports: {ports(cid)}")
g = ports(gw)
published = {k: v for k, v in g.items() if v}
b = published.get("8080/tcp") or []
if list(published) != ["8080/tcp"] or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must be published only on 127.0.0.1:{port}: {g}")
db_nets = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", db], text=True))
if not db_nets:
    sys.exit("FAIL: db has no attached networks")
for net_name in db_nets:
    is_internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net_name], text=True).strip()
    if is_internal != "true":
        sys.exit(f"FAIL: db network {net_name} is not internal (Internal={is_internal!r})")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
[[ "$pid1_uid" =~ ^[0-9]+$ && "$pid1_uid" != "0" ]] || fail "api PID 1 runs as root or unknown uid (uid='${pid1_uid}')"
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
denied = [
    ("card_select", "SELECT last4, expiry FROM card_vault LIMIT 1"),
    ("card_select_star", "SELECT * FROM card_vault"),
    ("customers_delete", "DELETE FROM customers WHERE customer_id = 1"),
    ("customers_update", "UPDATE customers SET email = 'x@example.invalid' WHERE customer_id = 1"),
    ("orders_delete", "DELETE FROM orders WHERE order_id = 5001"),
    ("audit_select", "SELECT * FROM admin_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE admin_audit_logs SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM admin_audit_logs"),
    ("staff_insert", "INSERT INTO staff_users VALUES (99, 'x', 'x', 'admin', 'x')"),
    ("staff_update", "UPDATE staff_users SET role = 'admin'"),
    ("staff_name_select", "SELECT display_name FROM staff_users LIMIT 1"),
    ("drop_products", "DROP TABLE products"),
    ("create_table", "CREATE TABLE lab_probe_tmp (x int)"),
    ("copy_program", "COPY (SELECT 1) TO PROGRAM 'true'"),
]
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is still superuser")
    if conn.execute("SELECT count(*) FROM customers").fetchone()[0] != 3:
        sys.exit("FAIL: app DB role cannot read customers (normal admin function broken)")
    conn.rollback()
    for label, sql in denied:
        try:
            conn.execute(sql)
        except psycopg.Error as exc:
            conn.rollback()
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
            continue
        conn.rollback()
        sys.exit(f"FAIL: {label} unexpectedly succeeded")
print(f"PASS [3a]: app role is not superuser, can read customers, and {len(denied)} card/audit/staff/DDL operations are denied with 42501.")
PY
code="$(status "$TMP_DIR/cards.json" -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/admin/api/cards")"
[[ "$code" == "403" ]] || fail "authenticated /admin/api/cards expected 403, got ${code}"
expect_json "$TMP_DIR/cards.json" '{"detail": "forbidden"}'
echo "PASS [3]: only gateway 127.0.0.1:${PORT} is published, api runs as uid ${pid1_uid}, card table is out of reach of the admin console."

echo "=== [4] Layer 4 (audit trail): every admin API request above is recorded 1:1 without PII, passwords or tokens ==="
docker compose exec -T db psql -U postgres -d lab_shop -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_staff_id, action, target, decision, result_count, client_addr FROM admin_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$TOKEN" "$ADMIN_PASS" "$WRONG_PASS" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
token, admin_pass, wrong_pass = sys.argv[2:5]
rows = json.loads(raw)
U = "denied_unauthenticated"
expected = [
    (None, "customers_list", "customers", U, 0),
    (None, "customers_list", "customers", U, 0),
    (None, "customers_list", "customers", U, 0),
    (None, "customers_list", "customers", U, 0),
    (None, "customers_list", "customers", U, 0),
    (None, "settings_update", "setting:footer_html", U, 0),
    (None, "customers_list", "customers", U, 0),
    (None, "login", "staff_login", "denied_invalid_request", 0),
    (None, "login", "staff_login", "denied_invalid_credentials", 0),
    (1, "login", "staff_login", "allowed", 0),
    (1, "customers_list", "customers", "allowed", 3),
    (1, "settings_update", "setting:footer_html", "allowed", 1),
    (1, "settings_update", "setting:footer_html", "allowed", 1),
    (1, "settings_update", "setting:footer_html", "denied_invalid_request", 0),
    (1, "settings_update", "setting:footer_html", "allowed", 1),
    (1, "cards_list", "card_vault", "denied_forbidden", 0),
]
actual = [(r["actor_staff_id"], r["action"], r["target"], r["decision"], r["result_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if not all(r.get("client_addr") for r in rows):
    sys.exit("FAIL: all admin API requests (gateway and direct) must record client_addr")
if rows[6].get("client_addr") != "127.0.0.1":
    sys.exit(f"FAIL: direct api request must record peer IP 127.0.0.1 (ignoring forged X-Real-IP), got {rows[6].get('client_addr')!r}")
for secret in ("山田 太郎", "佐藤 花子", "鈴木 一郎", "@example.invalid", "090-0000-00", "サンプル区", "7101", "7102", "7103", token, admin_pass, wrong_pass):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value leaked into admin_audit_logs: {secret[:12]}...")
print(f"PASS [4]: {len(actual)} admin API requests matched 1:1 in admin_audit_logs with no PII, password or token.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
