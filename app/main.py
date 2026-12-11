"""
架空の通販サイト「Lab Demo Shop」（教材用・多層修正済みの solution ブランチ）。

修正した層:
  1. 管理者認証層   : クライアントが付けられるヘッダーを信用せず、サーバー側セッションだけで管理者を確かめる
  2. 決済ページ保全層: 決済画面に管理画面から書き換えられる HTML を出さず、CSP で読み込み先・通信先・送信先を自オリジンに限る
  3. 権限分離層     : DB 接続ロールを最小権限にし、管理画面からカード情報の表を読めないようにする（db/init.sql と併せて）
  4. 操作記録層     : 管理 API の許可・拒否を、個人情報・パスワード・トークンを含めずに admin_audit_logs に記録する

公表された構造を学ぶために創作した最小構成であり、実在するシステムの再現ではありません。
"""
import html
import os
import secrets
import socket

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-lab-d177-shop"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
EDITABLE_SETTINGS = {"footer_html"}

# 層1：本番で要らない API 仕様の公開を止める
app = FastAPI(title="Lab Demo Shop (hardened solution)", docs_url=None, redoc_url=None, openapi_url=None)

# 層2：決済画面に付ける CSP。スクリプト・通信・フォーム送信先を自オリジンに限り、インラインスクリプトを許さない
CHECKOUT_CSP = (
    "default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; "
    "img-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)
STOREFRONT_CSP = (
    "default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def page(title: str, body: str, footer: str = "") -> str:
    return f"""<!doctype html>
<html lang="ja">
<head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body>
{body}
<footer class="site-footer">
{footer}
</footer>
</body>
</html>
"""


def html_response(content: str, csp: str) -> HTMLResponse:
    return HTMLResponse(
        content,
        headers={
            "Content-Security-Policy": csp,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


def load_footer_text(conn) -> str:
    row = conn.execute(
        "SELECT setting_value FROM site_settings WHERE setting_key = 'footer_html'"
    ).fetchone()
    # 層2：設定値は HTML として解釈させず、文字として表示する
    return html.escape(row["setting_value"]) if row else ""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM products").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "products_seeded": n}


# ---------------------------------------------------------------------------
# 店頭（購入者向け）
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def storefront():
    with db() as conn:
        products = conn.execute(
            "SELECT product_code, name, price_yen FROM products ORDER BY product_code"
        ).fetchall()
        footer = load_footer_text(conn)
    items = "".join(
        f"<li>{html.escape(p['product_code'])} {html.escape(p['name'])} {p['price_yen']}円</li>"
        for p in products
    )
    body = (
        "<h1>Lab Demo Shop（架空の通販サイト）</h1>"
        f"<ul class=\"products\">{items}</ul>"
        "<p><a href=\"/checkout\">お支払いへ進む</a></p>"
    )
    return html_response(page("Lab Demo Shop", body, footer), STOREFRONT_CSP)


# 層2：決済画面は固定のテンプレートだけで組み立て、管理画面から書き換えられる部分を持たない
CHECKOUT_BODY = """<h1>お支払い（デモ）</h1>
<p>架空の決済画面です。入力値はどこにも保存・送信されません。実在のカード番号を入力しないでください。</p>
<form id="card-form" method="post" action="/checkout/complete">
  <label>カード番号 <input id="card-number" name="card_number" autocomplete="off" inputmode="numeric"></label>
  <label>有効期限 <input id="card-exp" name="card_exp" autocomplete="off" placeholder="MM/YY"></label>
  <label>セキュリティコード <input id="card-cvc" name="card_cvc" autocomplete="off"></label>
  <button type="submit">支払う（デモ）</button>
</form>
<script src="/static/checkout.js"></script>"""

CHECKOUT_JS = """document.getElementById("card-number").addEventListener("input", function (e) {
  e.target.value = e.target.value.replace(/[^0-9 ]/g, "");
});
"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    return html_response(page("お支払い | Lab Demo Shop", CHECKOUT_BODY), CHECKOUT_CSP)


@app.get("/static/checkout.js")
def checkout_js():
    return Response(
        CHECKOUT_JS,
        media_type="application/javascript",
        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.post("/checkout/complete", response_class=HTMLResponse)
def checkout_complete():
    # デモのため入力値は読み取らず、何も保存しない
    return html_response(page("お支払い | Lab Demo Shop", "<p>デモのため決済処理は行いません。</p>"), CHECKOUT_CSP)


# ---------------------------------------------------------------------------
# 管理システム（店舗スタッフ向け API）
# ---------------------------------------------------------------------------
def bearer_token(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


def _gateway_addrs() -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo("gateway", None)}
    except OSError:
        return set()


def client_addr(request: Request) -> str:
    peer = request.client.host if request.client else ""
    # 信頼する gateway（Nginx）経由のときだけ X-Real-IP を採用し、直接通信では接続元 IP にフォールバックする
    if peer and peer in _gateway_addrs():
        forwarded = request.headers.get("x-real-ip", "").strip()
        if forwarded:
            return forwarded[:64]
    return peer[:64]


def audit(conn, request: Request, actor, action: str, target: str, decision: str, count: int = 0) -> None:
    # 層4：誰が・何を・どの対象に・許可か拒否か・件数だけを残す。氏名・連絡先・パスワード・トークンは入れない
    conn.execute(
        "INSERT INTO admin_audit_logs (actor_staff_id, action, target, decision, result_count, client_addr) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, action, target, decision, count, client_addr(request)),
    )


def current_staff(request: Request, conn):
    # 層1：X-Staff-Role などクライアントが付けられるヘッダーは見ない。サーバー側セッションだけで確かめる
    token = bearer_token(request)
    if not token or len(token) > 256:
        return None
    return conn.execute(
        "SELECT s.staff_id, u.role FROM staff_sessions s JOIN staff_users u USING (staff_id) "
        "WHERE s.session_token = %s AND s.expires_at > now() AND u.role = 'admin'",
        (token,),
    ).fetchone()


def json_error(detail: str, status: int) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers={"Cache-Control": "no-store"})


def require_admin(request: Request, conn, action: str, target: str):
    staff = current_staff(request, conn)
    if not staff:
        audit(conn, request, None, action, target, "denied_unauthenticated")
        return None, json_error("authentication_required", 401)
    return staff, None


@app.post("/admin/api/login")
async def admin_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        with db() as conn:
            audit(conn, request, None, "login", "staff_login", "denied_invalid_request")
        return json_error("invalid_request", 400)
    if not isinstance(body, dict):
        with db() as conn:
            audit(conn, request, None, "login", "staff_login", "denied_invalid_request")
        return json_error("invalid_request", 400)
    login_id = str(body.get("login_id", ""))[:128]
    password = str(body.get("password", ""))[:256]
    with db() as conn:
        row = conn.execute(
            "SELECT staff_id FROM staff_users "
            "WHERE login_id = %s AND password_hash = crypt(%s, password_hash) AND role = 'admin'",
            (login_id, password),
        ).fetchone()
        if not row:
            audit(conn, request, None, "login", "staff_login", "denied_invalid_credentials")
            return json_error("invalid_credentials", 401)
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO staff_sessions (session_token, staff_id, expires_at) "
            "VALUES (%s, %s, now() + interval '30 minutes')",
            (token, row["staff_id"]),
        )
        audit(conn, request, row["staff_id"], "login", "staff_login", "allowed")
    return JSONResponse({"token": token, "expires_in": 1800}, headers={"Cache-Control": "no-store"})


@app.get("/admin/api/customers")
def admin_customers(request: Request):
    with db() as conn:
        staff, err = require_admin(request, conn, "customers_list", "customers")
        if err:
            return err
        rows = conn.execute(
            "SELECT c.customer_id, c.full_name, c.email, c.phone, c.address, "
            "count(o.order_id) AS order_count "
            "FROM customers c LEFT JOIN orders o USING (customer_id) "
            "GROUP BY c.customer_id ORDER BY c.customer_id"
        ).fetchall()
        audit(conn, request, staff["staff_id"], "customers_list", "customers", "allowed", len(rows))
    return JSONResponse({"count": len(rows), "customers": rows}, headers={"Cache-Control": "no-store"})


@app.put("/admin/api/settings/{setting_key}")
async def admin_update_setting(setting_key: str, request: Request):
    target = f"setting:{setting_key}"[:80] if setting_key in EDITABLE_SETTINGS else "setting:unknown"
    with db() as conn:
        staff, err = require_admin(request, conn, "settings_update", target)
        if err:
            return err
        if setting_key not in EDITABLE_SETTINGS:
            audit(conn, request, staff["staff_id"], "settings_update", target, "denied_unknown_setting")
            return json_error("unknown_setting", 404)
        try:
            body = await request.json()
        except Exception:
            audit(conn, request, staff["staff_id"], "settings_update", target, "denied_invalid_request")
            return json_error("invalid_request", 400)
        if not isinstance(body, dict) or not isinstance(body.get("value"), str) or len(body["value"]) > 4000:
            audit(conn, request, staff["staff_id"], "settings_update", target, "denied_invalid_request")
            return json_error("invalid_request", 400)
        conn.execute(
            "INSERT INTO site_settings (setting_key, setting_value, updated_at) VALUES (%s, %s, now()) "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = now()",
            (setting_key, body["value"]),
        )
        audit(conn, request, staff["staff_id"], "settings_update", target, "allowed", 1)
    return JSONResponse({"updated": setting_key}, headers={"Cache-Control": "no-store"})


@app.get("/admin/api/cards")
def admin_cards(request: Request):
    with db() as conn:
        staff, err = require_admin(request, conn, "cards_list", "card_vault")
        if err:
            return err
        # 層3：管理画面はカード情報の表を扱わない（DB 側でも lab_app に card_vault の権限を与えていない）
        audit(conn, request, staff["staff_id"], "cards_list", "card_vault", "denied_forbidden")
    return json_error("forbidden", 403)
