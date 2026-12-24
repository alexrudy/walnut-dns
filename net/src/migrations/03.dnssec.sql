-- DNSSEC signing keys. Private keys are sealed with a master key which is not stored here.
CREATE TABLE IF NOT EXISTS dnssec_key (
    id          STRING  NOT NULL PRIMARY KEY,
    zone_id     STRING  NOT NULL REFERENCES zone (id) ON DELETE CASCADE,
    role        INTEGER NOT NULL,   -- 1 = KSK, 2 = ZSK, 3 = CSK
    algorithm   INTEGER NOT NULL,   -- DNSSEC algorithm number
    key_tag     INTEGER NOT NULL,
    public_key  BLOB    NOT NULL,
    private_key BLOB    NOT NULL,   -- ciphertext
    nonce       BLOB    NOT NULL,
    kek_id      STRING  NOT NULL,   -- which master key sealed this row
    state       INTEGER NOT NULL,   -- 1 = published, 2 = active, 3 = retired
    created_at  STRING  NOT NULL,
    activate_at STRING,
    retire_at   STRING,
    delete_at   STRING
);
CREATE INDEX IF NOT EXISTS idx_dnssec_key_zone_id ON dnssec_key (zone_id);

-- How each zone is signed. A zone without a row is not signed by us.
CREATE TABLE IF NOT EXISTS zone_dnssec (
    zone_id        STRING  NOT NULL PRIMARY KEY REFERENCES zone (id) ON DELETE CASCADE,
    enabled        BOOLEAN NOT NULL,
    nx_proof       INTEGER NOT NULL,  -- 1 = NSEC, 2 = NSEC3
    nsec3_salt     BLOB,
    nsec3_iters    INTEGER,
    nsec3_opt_out  BOOLEAN,
    sig_validity   INTEGER NOT NULL,  -- seconds
    resign_before  INTEGER NOT NULL   -- re-sign when this close to expiry, seconds
);
