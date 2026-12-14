CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  github_token TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS org_sessions (
  token TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

ALTER TABLE workspaces ADD COLUMN org_id TEXT;

CREATE TABLE IF NOT EXISTS questionnaire_links (
  token TEXT PRIMARY KEY,
  org_id TEXT,
  supplier_id TEXT NOT NULL,
  supplier_name TEXT NOT NULL,
  supplier_json TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  submitted_at TEXT,
  response_json TEXT,
  proof_name TEXT,
  proof_content TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS drift_alert_configs (
  id TEXT PRIMARY KEY,
  org_id TEXT,
  webhook_url TEXT,
  email_to TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_alert_at TEXT,
  last_alert_status TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_org ON org_sessions(org_id);
CREATE INDEX IF NOT EXISTS idx_qlinks_supplier ON questionnaire_links(supplier_id);
