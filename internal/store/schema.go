package store

const schemaVersion = 1

const schemaSQL = `
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    config_hash TEXT NOT NULL DEFAULT '',
    targets_source TEXT NOT NULL DEFAULT '',
    tag TEXT
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    target TEXT NOT NULL,
    ip TEXT NOT NULL,
    hostname TEXT
);
CREATE INDEX IF NOT EXISTS idx_hosts_scan_ip ON hosts(scan_id, ip);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    port INTEGER NOT NULL,
    proto TEXT NOT NULL DEFAULT 'tcp',
    state TEXT NOT NULL,
    latency_ms INTEGER,
    reason TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ports_unique ON ports(scan_id, host_id, proto, port);
CREATE INDEX IF NOT EXISTS idx_ports_scan_host ON ports(scan_id, host_id);

CREATE TABLE IF NOT EXISTS fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    port_id INTEGER NOT NULL REFERENCES ports(id),
    kind TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_fingerprints_scan_kind ON fingerprints(scan_id, kind);
`
