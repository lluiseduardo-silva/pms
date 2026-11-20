CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE CHECK (email = lower(email)),
  password_hash text NOT NULL,
  role text NOT NULL CHECK (role IN ('admin','viewer')),
  disabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sessions (
  token_hash bytea PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expires_at ON sessions (expires_at);

CREATE TABLE audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  actor text NOT NULL,
  action text NOT NULL CHECK (action IN ('create','update','delete','login','issue','renew')),
  entity_type text NOT NULL,
  entity_id text NOT NULL,
  config_version bigint,
  before jsonb,
  after jsonb
);
CREATE INDEX audit_log_entity ON audit_log (entity_type, entity_id, id DESC);

CREATE TABLE config_state (
  id boolean PRIMARY KEY DEFAULT true CHECK (id),
  version bigint NOT NULL
);
INSERT INTO config_state (version) VALUES (0);

CREATE TABLE settings (key text PRIMARY KEY, value jsonb NOT NULL);
INSERT INTO settings (key, value) VALUES ('acme_directory', '"staging"'), ('acme_contact_email', '""');

CREATE TABLE edges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  token_hash bytea NOT NULL UNIQUE,
  disabled boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE edge_status (
  edge_id uuid PRIMARY KEY REFERENCES edges(id) ON DELETE CASCADE,
  applied_version bigint NOT NULL,
  report jsonb NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE pools (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  algorithm text NOT NULL DEFAULT 'round_robin' CHECK (algorithm IN ('round_robin','random','ip_hash')),
  upstream_tls boolean NOT NULL DEFAULT false,
  upstream_sni text,
  upstream_verify boolean NOT NULL DEFAULT true,
  hc_kind text NOT NULL DEFAULT 'tcp' CHECK (hc_kind IN ('none','tcp','http')),
  hc_path text NOT NULL DEFAULT '/',
  hc_host text NOT NULL DEFAULT '',
  hc_expect_status integer NOT NULL DEFAULT 200 CHECK (hc_expect_status BETWEEN 100 AND 599),
  hc_interval_secs integer NOT NULL DEFAULT 5 CHECK (hc_interval_secs BETWEEN 1 AND 3600),
  hc_timeout_ms integer NOT NULL DEFAULT 2000 CHECK (hc_timeout_ms BETWEEN 100 AND 60000),
  hc_fail_threshold integer NOT NULL DEFAULT 2 CHECK (hc_fail_threshold BETWEEN 1 AND 100),
  hc_success_threshold integer NOT NULL DEFAULT 1 CHECK (hc_success_threshold BETWEEN 1 AND 100),
  connect_timeout_ms integer NOT NULL DEFAULT 5000 CHECK (connect_timeout_ms BETWEEN 100 AND 600000),
  read_timeout_ms integer NOT NULL DEFAULT 60000 CHECK (read_timeout_ms BETWEEN 100 AND 3600000),
  write_timeout_ms integer NOT NULL DEFAULT 60000 CHECK (write_timeout_ms BETWEEN 100 AND 3600000),
  idle_timeout_ms integer NOT NULL DEFAULT 60000 CHECK (idle_timeout_ms BETWEEN 100 AND 3600000),
  row_version integer NOT NULL DEFAULT 1,
  CHECK (NOT upstream_tls OR upstream_sni IS NOT NULL)
);
CREATE TABLE pool_targets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  pool_id uuid NOT NULL REFERENCES pools(id) ON DELETE CASCADE,
  address text NOT NULL,
  weight integer NOT NULL DEFAULT 1 CHECK (weight BETWEEN 1 AND 1000),
  enabled boolean NOT NULL DEFAULT true,
  UNIQUE (pool_id, address)
);

CREATE TABLE access_lists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  satisfy text NOT NULL DEFAULT 'all' CHECK (satisfy IN ('all','any')),
  row_version integer NOT NULL DEFAULT 1
);
CREATE TABLE access_list_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  access_list_id uuid NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  position integer NOT NULL,
  action text NOT NULL CHECK (action IN ('allow','deny')),
  cidr cidr NOT NULL,
  UNIQUE (access_list_id, position)
);
CREATE TABLE access_list_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  access_list_id uuid NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  username text NOT NULL,
  password_hash text NOT NULL,
  UNIQUE (access_list_id, username)
);

CREATE TABLE dns_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  provider text NOT NULL CHECK (provider IN ('cloudflare','route53')),
  secret_enc bytea NOT NULL,
  row_version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE certificates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  source text NOT NULL CHECK (source IN ('acme','custom')),
  domains text[] NOT NULL CHECK (cardinality(domains) BETWEEN 1 AND 100),
  challenge text CHECK (challenge IN ('http-01','dns-01')),
  dns_credential_id uuid REFERENCES dns_credentials(id) ON DELETE RESTRICT,
  status text NOT NULL CHECK (status IN ('pending','active')),
  cert_chain_pem text,
  private_key_enc bytea,
  not_before timestamptz,
  not_after timestamptz,
  renew_after timestamptz,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  lease_owner uuid,
  lease_until timestamptz,
  row_version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((source = 'acme') = (challenge IS NOT NULL)),
  CHECK (challenge IS DISTINCT FROM 'dns-01' OR dns_credential_id IS NOT NULL),
  CHECK (status <> 'active' OR (cert_chain_pem IS NOT NULL AND private_key_enc IS NOT NULL AND not_after IS NOT NULL))
);
CREATE INDEX certificates_due ON certificates (next_attempt_at) WHERE source = 'acme';
CREATE INDEX certificates_dns_credential ON certificates (dns_credential_id);

CREATE TABLE acme_accounts (
  directory_url text PRIMARY KEY,
  credentials_enc bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE acme_http01 (
  token text PRIMARY KEY,
  key_authorization text NOT NULL,
  certificate_id uuid NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE http_hosts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind text NOT NULL CHECK (kind IN ('proxy','redirect')),
  pool_id uuid REFERENCES pools(id) ON DELETE RESTRICT,
  preserve_host boolean NOT NULL DEFAULT true,
  redirect_target text,
  redirect_status integer CHECK (redirect_status IN (301,302,307,308)),
  redirect_preserve_path boolean NOT NULL DEFAULT true,
  certificate_id uuid REFERENCES certificates(id) ON DELETE RESTRICT,
  force_https boolean NOT NULL DEFAULT false,
  hsts boolean NOT NULL DEFAULT false,
  access_list_id uuid REFERENCES access_lists(id) ON DELETE RESTRICT,
  enabled boolean NOT NULL DEFAULT true,
  row_version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((kind = 'proxy' AND pool_id IS NOT NULL AND redirect_target IS NULL AND redirect_status IS NULL)
      OR (kind = 'redirect' AND pool_id IS NULL AND redirect_target IS NOT NULL AND redirect_status IS NOT NULL)),
  CHECK (NOT force_https OR certificate_id IS NOT NULL),
  CHECK (NOT hsts OR force_https)
);
CREATE INDEX http_hosts_pool ON http_hosts (pool_id);
CREATE INDEX http_hosts_certificate ON http_hosts (certificate_id);
CREATE INDEX http_hosts_access_list ON http_hosts (access_list_id);
CREATE TABLE http_host_domains (
  domain text PRIMARY KEY CHECK (domain = lower(domain)),
  host_id uuid NOT NULL REFERENCES http_hosts(id) ON DELETE CASCADE
);
CREATE INDEX http_host_domains_host ON http_host_domains (host_id);

CREATE TABLE streams (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  listen_port integer NOT NULL UNIQUE CHECK (listen_port BETWEEN 1 AND 65535),
  pool_id uuid NOT NULL REFERENCES pools(id) ON DELETE RESTRICT,
  enabled boolean NOT NULL DEFAULT true,
  row_version integer NOT NULL DEFAULT 1
);
CREATE INDEX streams_pool ON streams (pool_id);
