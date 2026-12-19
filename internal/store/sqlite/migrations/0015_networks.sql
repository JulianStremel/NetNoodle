-- Networks that a source knows with their configuration (D-076).
CREATE TABLE networks (
    source     TEXT NOT NULL,
    id         TEXT NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    cidrs      TEXT NOT NULL DEFAULT '[]',
    vlan       INTEGER NOT NULL DEFAULT 0,
    purpose    TEXT NOT NULL DEFAULT '',
    zone       TEXT NOT NULL DEFAULT '',
    isolated   INTEGER NOT NULL DEFAULT 0 CHECK (isolated IN (0,1)),
    router_id  INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (source, id)
);

-- Whether new connections from one network of a source reach another.
CREATE TABLE network_rules (
    source     TEXT NOT NULL,
    from_id    TEXT NOT NULL,
    to_id      TEXT NOT NULL,
    action     TEXT NOT NULL CHECK (action IN ('allow','block')),
    partial    INTEGER NOT NULL DEFAULT 0 CHECK (partial IN (0,1)),
    name       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (source, from_id, to_id)
);
