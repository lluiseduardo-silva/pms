ALTER TABLE tunnel_dns ADD COLUMN applied_at timestamptz;
ALTER TABLE tunnel_dns ADD COLUMN exclusive boolean NOT NULL DEFAULT false;
UPDATE tunnel_dns SET applied_at = now(), exclusive = true WHERE state = 'applied';

CREATE TABLE tunnel_drains (
  tunnel_id uuid NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
  hostname text NOT NULL CHECK (hostname = lower(hostname)),
  until timestamptz NOT NULL,
  PRIMARY KEY (tunnel_id, hostname)
);
