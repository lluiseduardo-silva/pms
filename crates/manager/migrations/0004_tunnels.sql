CREATE TABLE tunnels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name text NOT NULL UNIQUE,
  dns_credential_id uuid NOT NULL REFERENCES dns_credentials(id) ON DELETE RESTRICT,
  account_id text,
  cf_tunnel_id uuid,
  token_enc bytea,
  ingress_hash text,
  cf_status text CHECK (cf_status IN ('inactive','healthy','degraded','down')),
  deleting boolean NOT NULL DEFAULT false,
  attempts integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  last_error text,
  lease_owner uuid,
  lease_until timestamptz,
  row_version integer NOT NULL DEFAULT 1,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (token_enc IS NULL OR cf_tunnel_id IS NOT NULL)
);

ALTER TABLE http_hosts ADD COLUMN tunnel_id uuid REFERENCES tunnels(id) ON DELETE RESTRICT;
CREATE INDEX http_hosts_tunnel ON http_hosts (tunnel_id);

CREATE TABLE tunnel_dns (
  hostname text PRIMARY KEY CHECK (hostname = lower(hostname)),
  tunnel_id uuid NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
  state text NOT NULL CHECK (state IN ('pending','needs_confirmation','applied','restoring')),
  confirmed boolean NOT NULL DEFAULT false,
  zone_id text,
  record_id text,
  found jsonb,
  previous jsonb,
  last_error text
);
CREATE INDEX tunnel_dns_tunnel ON tunnel_dns (tunnel_id);

INSERT INTO settings (key, value) VALUES ('tunnel_direct_cidrs', '[]');
