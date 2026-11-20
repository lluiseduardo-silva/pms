INSERT INTO settings (key, value) VALUES
  ('trusted_proxy_cidrs', '[]'),
  ('trusted_proxy_header', '"x_forwarded_for"');

CREATE TABLE edge_traffic (
  edge_id uuid NOT NULL REFERENCES edges(id) ON DELETE CASCADE,
  boot_id uuid NOT NULL,
  seq bigint NOT NULL,
  host text NOT NULL,
  bucket_at timestamptz NOT NULL,
  duration_secs integer NOT NULL CHECK (duration_secs > 0),
  s1xx bigint NOT NULL, s2xx bigint NOT NULL, s3xx bigint NOT NULL,
  s4xx bigint NOT NULL, s5xx bigint NOT NULL, no_response bigint NOT NULL,
  bytes_sent bigint NOT NULL,
  total_ms bigint[] NOT NULL CHECK (cardinality(total_ms) = 15),
  upstream_ms bigint[] NOT NULL CHECK (cardinality(upstream_ms) = 15),
  PRIMARY KEY (edge_id, boot_id, seq, host)
);
CREATE INDEX edge_traffic_bucket ON edge_traffic (bucket_at, host);
