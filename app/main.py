"""
架空の通販サイト「Lab Demo Shop」（教材用・脆弱性のある main ブランチ）。

この実装は公表された構造（管理者権限の不正取得 → 管理情報の閲覧・決済ページへの
不正なプログラムの設置・カード情報データベースへのアクセス、操作記録の欠落）を
学ぶために創作した最小構成であり、実在するシステムの再現ではありません。
"""
import html
import os
import secrets

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-lab-d177-shop"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Demo Shop (vulnerable main)")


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


def load_footer(conn) -> str:
    row = conn.execute(
        "SELECT setting_value FROM site_settings WHERE setting_key = 'footer_html'"
    ).fetchone()
    return row["setting_value"] if row else ""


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
        footer = load_footer(conn)
    items = "".join(
        f"<li>{html.escape(p['product_code'])} {html.escape(p['name'])} {p['price_yen']}円</li>"
        for p in products
    )
    body = (
        "<h1>Lab Demo Shop（架空の通販サイト）</h1>"
        f"<ul class=\"products\">{items}</ul>"
        "<p><a href=\"/checkout\">お支払いへ進む</a></p>"
    )
    # 脆弱性（教材）：管理画面で設定した HTML をそのまま出力している
    return HTMLResponse(page("Lab Demo Shop", body, footer))


CHECKOUT_BODY = """<h1>お支払い（デモ）</h1>
<p>架空の決済画面です。入力値はどこにも保存・送信されません。実在のカード番号を入力しないでください。</p>
<form id="card-form" method="post" action="/checkout/complete">
  <label>カード番号 <input id="card-number" name="card_number" autocomplete="off" inputmode="numeric"></label>
  <label>有効期限 <input id="card-exp" name="card_exp" autocomplete="off" placeholder="MM/YY"></label>
  <label>セキュリティコード <input id="card-cvc" name="card_cvc" autocomplete="off"></label>
  <button type="submit">支払う（デモ）</button>
</form>
<script>
  document.getElementById("card-number").addEventListener("input", function (e) {
    e.target.value = e.target.value.replace(/[^0-9 ]/g, "");
  });
</script>"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    with db() as conn:
        footer = load_footer(conn)
    # 脆弱性（教材）：決済ページにも管理画面から書き換えられる HTML（タグ置き場）をそのまま差し込み、
    # どこへ通信してよいかを制限するヘッダー（Content-Security-Policy）も送っていない
    return HTMLResponse(page("お支払い | Lab Demo Shop", CHECKOUT_BODY, footer))


@app.post("/checkout/complete", response_class=HTMLResponse)
def checkout_complete():
    # デモのため入力値は読み取らず、何も保存しない
    return HTMLResponse(page("お支払い | Lab Demo Shop", "<p>デモのため決済処理は行いません。</p>"))


# ---------------------------------------------------------------------------
# 管理システム（店舗スタッフ向け API）
# ---------------------------------------------------------------------------
def bearer_token(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


def current_staff(request: Request, conn):
    # 脆弱性（教材）：社内 SSO プロキシが付ける想定の X-Staff-Role ヘッダーをそのまま信用している。
    # ゲートウェイは外から届いた同名ヘッダーを消していないため、誰でも管理者を名乗れる。
    claimed = request.headers.get("x-staff-role", "").strip().lower()
    if claimed == "admin":
        return {"staff_id": 0, "role": "admin"}

    token = bearer_token(request)
    if not token:
        return None
    return conn.execute(
        "SELECT s.staff_id, u.role FROM staff_sessions s JOIN staff_users u USING (staff_id) "
        "WHERE s.session_token = %s AND s.expires_at > now()",
        (token,),
    ).fetchone()


def unauthorized():
    return JSONResponse({"detail": "authentication_required"}, status_code=401)


@app.post("/admin/api/login")
async def admin_login(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_request"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"detail": "invalid_request"}, status_code=400)
    login_id = str(body.get("login_id", ""))
    password = str(body.get("password", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT staff_id FROM staff_users "
            "WHERE login_id = %s AND password_hash = crypt(%s, password_hash)",
            (login_id, password),
        ).fetchone()
        if not row:
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO staff_sessions (session_token, staff_id, expires_at) "
            "VALUES (%s, %s, now() + interval '30 minutes')",
            (token, row["staff_id"]),
        )
    return {"token": token, "expires_in": 1800}


@app.get("/admin/api/customers")
def admin_customers(request: Request):
    with db() as conn:
        staff = current_staff(request, conn)
        if not staff:
            return unauthorized()
        rows = conn.execute(
            "SELECT c.customer_id, c.full_name, c.email, c.phone, c.address, "
            "count(o.order_id) AS order_count "
            "FROM customers c LEFT JOIN orders o USING (customer_id) "
            "GROUP BY c.customer_id ORDER BY c.customer_id"
        ).fetchall()
    return {"count": len(rows), "customers": rows}


@app.put("/admin/api/settings/{setting_key}")
async def admin_update_setting(setting_key: str, request: Request):
    with db() as conn:
        staff = current_staff(request, conn)
        if not staff:
            return unauthorized()
        if setting_key != "footer_html":
            return JSONResponse({"detail": "unknown_setting"}, status_code=404)
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"detail": "invalid_request"}, status_code=400)
        if not isinstance(body, dict) or not isinstance(body.get("value"), str):
            return JSONResponse({"detail": "invalid_request"}, status_code=400)
        conn.execute(
            "INSERT INTO site_settings (setting_key, setting_value, updated_at) VALUES (%s, %s, now()) "
            "ON CONFLICT (setting_key) DO UPDATE SET setting_value = EXCLUDED.setting_value, updated_at = now()",
            (setting_key, body["value"]),
        )
    return {"updated": setting_key}


@app.get("/admin/api/cards")
def admin_cards(request: Request):
    with db() as conn:
        staff = current_staff(request, conn)
        if not staff:
            return unauthorized()
        # 脆弱性（教材）：管理画面の DB 接続ロールがスーパーユーザーで、
        # 保存しているカード情報（ブランド・下4桁・有効期限）まで管理画面から読める
        rows = conn.execute(
            "SELECT c.full_name, v.brand, v.last4, v.expiry "
            "FROM card_vault v JOIN customers c USING (customer_id) ORDER BY v.customer_id"
        ).fetchall()
    return {"count": len(rows), "cards": rows}
