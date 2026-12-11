-- 架空の通販サイト「Lab Demo Shop」の初期データ（教材用・脆弱性のある main ブランチ）
-- データはすべて架空です。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 脆弱性（教材）：アプリ（店頭と管理システムの両方）が使う接続ロールがスーパーユーザー
CREATE ROLE lab_app LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

CREATE TABLE products (
    product_code TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    price_yen    INTEGER NOT NULL
);

CREATE TABLE customers (
    customer_id INTEGER PRIMARY KEY,
    full_name   TEXT NOT NULL,
    email       TEXT NOT NULL,
    phone       TEXT NOT NULL,
    address     TEXT NOT NULL
);

CREATE TABLE orders (
    order_id    INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL REFERENCES customers (customer_id),
    product_code TEXT NOT NULL REFERENCES products (product_code),
    status      TEXT NOT NULL
);

-- 保存しているカード情報はブランド・下4桁・有効期限のみ（番号全桁・セキュリティコードは持たない）
CREATE TABLE card_vault (
    customer_id INTEGER PRIMARY KEY REFERENCES customers (customer_id),
    brand       TEXT NOT NULL,
    last4       TEXT NOT NULL,
    expiry      TEXT NOT NULL
);

CREATE TABLE site_settings (
    setting_key   TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE staff_users (
    staff_id      INTEGER PRIMARY KEY,
    login_id      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL,
    password_hash TEXT NOT NULL
);

CREATE TABLE staff_sessions (
    session_token TEXT PRIMARY KEY,
    staff_id      INTEGER NOT NULL REFERENCES staff_users (staff_id),
    expires_at    TIMESTAMPTZ NOT NULL
);

-- 管理操作の記録用テーブル。main では何も書き込まれない
CREATE TABLE admin_audit_logs (
    log_id         BIGSERIAL PRIMARY KEY,
    occurred_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_staff_id INTEGER,
    action         TEXT NOT NULL,
    target         TEXT NOT NULL,
    decision       TEXT NOT NULL,
    result_count   INTEGER NOT NULL DEFAULT 0,
    client_addr    TEXT
);

INSERT INTO products (product_code, name, price_yen) VALUES
    ('LAB-P001', 'サンプル雑貨 A', 1200),
    ('LAB-P002', 'サンプル雑貨 B', 2400),
    ('LAB-P003', 'サンプル雑貨 C', 3600);

INSERT INTO customers (customer_id, full_name, email, phone, address) VALUES
    (1, '山田 太郎', 'taro.yamada@example.invalid', '090-0000-0011', '東京都サンプル区1-1-1'),
    (2, '佐藤 花子', 'hanako.sato@example.invalid', '090-0000-0022', '東京都サンプル区2-2-2'),
    (3, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0033', '東京都サンプル区3-3-3');

INSERT INTO orders (order_id, customer_id, product_code, status) VALUES
    (5001, 1, 'LAB-P001', 'unshipped'),
    (5002, 1, 'LAB-P003', 'shipped'),
    (5003, 2, 'LAB-P002', 'unshipped'),
    (5004, 3, 'LAB-P001', 'unshipped');

INSERT INTO card_vault (customer_id, brand, last4, expiry) VALUES
    (1, 'DEMO-BRAND-A', '7101', '11/29'),
    (2, 'DEMO-BRAND-B', '7102', '04/30'),
    (3, 'DEMO-BRAND-A', '7103', '08/28');

INSERT INTO site_settings (setting_key, setting_value) VALUES
    ('footer_html', '<p class="notice">Lab Demo Shop は架空の教材用サイトです。</p>');

INSERT INTO staff_users (staff_id, login_id, display_name, role, password_hash) VALUES
    (1, 'demo_admin', 'デモ管理者', 'admin', crypt('demo_admin_pass_change_me', gen_salt('bf', 8)));
