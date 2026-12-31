-- Cached zone delegations (NS sets plus glue) for the recursive resolver.
-- Names are stored lowercased. Only class IN is cached.
CREATE TABLE IF NOT EXISTS delegation (
    zone STRING NOT NULL PRIMARY KEY,
    expires INTEGER NOT NULL -- milliseconds since the epoch
);
CREATE INDEX IF NOT EXISTS idx_delegation_expires ON delegation (expires);

CREATE TABLE IF NOT EXISTS delegation_server (
    zone STRING NOT NULL REFERENCES delegation (zone) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    ns_name STRING NOT NULL,
    addr STRING, -- NULL when no glue is known for this nameserver
    addr_expires INTEGER
);
CREATE INDEX IF NOT EXISTS idx_delegation_server_zone ON delegation_server (zone, position);
