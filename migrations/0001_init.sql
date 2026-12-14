CREATE TABLE IF NOT EXISTS workspaces (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  source_type TEXT NOT NULL DEFAULT 'custom',
  dataset_json TEXT NOT NULL,
  partner_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_history (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 443,
  tls_version TEXT,
  key_exchange TEXT,
  signature_alg TEXT,
  cert_subject TEXT,
  cert_issuer TEXT,
  cert_expiry TEXT,
  transport_score REAL,
  signature_score REAL,
  status TEXT NOT NULL,
  detail TEXT NOT NULL,
  scanned_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workspaces_updated ON workspaces(updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_scanned ON scan_history(scanned_at DESC);
