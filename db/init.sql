-- 演習用の架空データ（実在の会社・人物・鍵ではない）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_meta (seed text NOT NULL);

CREATE TABLE tenants (
  tenant_id    text PRIMARY KEY,
  display_name text NOT NULL
);

-- テナント別の署名鍵
CREATE TABLE tenant_keys (
  kid        text PRIMARY KEY,
  tenant_id  text NOT NULL REFERENCES tenants (tenant_id),
  alg        text NOT NULL DEFAULT 'HS256' CHECK (alg IN ('HS256', 'HS384', 'HS512')),
  secret     text NOT NULL DEFAULT '',
  status     text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE clients (
  client_id     text PRIMARY KEY,
  secret_sha256 text NOT NULL,
  tenant_id     text NOT NULL REFERENCES tenants (tenant_id),
  scopes        text NOT NULL
);

CREATE TABLE reports (
  id        integer PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES tenants (tenant_id),
  title     text NOT NULL
);

INSERT INTO tenants VALUES
  ('tenant-a', '架空商店A'),
  ('tenant-b', '架空商店B'),
  ('tenant-c', '架空商店C（登録の途中）'),
  ('tenant-d', '架空商店D（旧システムから移行）');

INSERT INTO tenant_keys (kid, tenant_id, alg, secret) VALUES
  ('key-a-2026', 'tenant-a', 'HS256', 'lab-demo-only-a-e3e7e3707fc91ea66d4ee1246cfdbcde'),
  ('key-b-2026', 'tenant-b', 'HS512', 'lab-demo-only-b-55f97a6977a47dce151b7af04281ef5d188f045ac8d2fe16f8b62cac55b60031'),
  ('key-d-2019', 'tenant-d', 'HS256', 'demo-old');
INSERT INTO tenant_keys (kid, tenant_id) VALUES ('key-c-2026', 'tenant-c');

INSERT INTO clients VALUES
  ('svc-portal', '16a08aaa5996aa7c86c736303fe5236bdb56a4546dd9c2a58c1e1900a878a383', 'tenant-a', 'reports:read vault:read'),
  ('svc-report', '22568b2e24fa3809b87cb80d0d4a63b362d3ecdf7600aebefbfa47d3629ab95c', 'tenant-b', 'reports:read'),
  ('svc-newshop', '03a9acbf898d7c079dc0c5f9ebc176848712e49f18eff26ec6c3aa84a1ed8c2b', 'tenant-c', 'reports:read'),
  ('svc-legacy', '8d37995740a78a36fc9a2597884e9ab2ec2b6fb357e8894041111a831eadaed8', 'tenant-d', 'reports:read');

INSERT INTO reports VALUES
  (1, 'tenant-a', '架空商店A 売上の月次報告'),
  (2, 'tenant-b', '架空商店B 在庫の週次報告'),
  (3, 'tenant-c', '架空商店C 開店準備の報告'),
  (4, 'tenant-d', '架空商店D 移行の報告');

GRANT SELECT ON lab_meta, tenants, tenant_keys, clients, reports TO lab_app;

-- 初期データの投入が最後まで終わった印
INSERT INTO lab_meta VALUES ('tenant-key-v1');
