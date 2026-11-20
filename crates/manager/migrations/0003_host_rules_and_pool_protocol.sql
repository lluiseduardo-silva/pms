ALTER TABLE pools
  ADD COLUMN upstream_protocol text NOT NULL DEFAULT 'http1'
    CHECK (upstream_protocol IN ('http1','http2'));

CREATE TABLE http_host_rules (
  host_id uuid NOT NULL REFERENCES http_hosts(id) ON DELETE CASCADE,
  position integer NOT NULL CHECK (position >= 0),
  match_kind text NOT NULL CHECK (match_kind IN ('exact','prefix')),
  path text NOT NULL CHECK (path LIKE '/%'),
  kind text NOT NULL CHECK (kind IN ('proxy','redirect')),
  pool_id uuid REFERENCES pools(id) ON DELETE RESTRICT,
  preserve_host boolean NOT NULL DEFAULT true,
  redirect_target text,
  redirect_status integer CHECK (redirect_status IN (301,302,307,308)),
  redirect_preserve_path boolean NOT NULL DEFAULT true,
  PRIMARY KEY (host_id, position),
  UNIQUE (host_id, match_kind, path),
  CHECK ((kind = 'proxy' AND pool_id IS NOT NULL AND redirect_target IS NULL AND redirect_status IS NULL)
      OR (kind = 'redirect' AND pool_id IS NULL AND redirect_target IS NOT NULL AND redirect_status IS NOT NULL))
);
CREATE INDEX http_host_rules_pool ON http_host_rules (pool_id);
