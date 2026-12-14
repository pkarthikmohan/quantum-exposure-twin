ALTER TABLE workspaces ADD COLUMN edit_token_hash TEXT;
ALTER TABLE workspaces ADD COLUMN is_locked INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS drift_events (
  id TEXT PRIMARY KEY,
  hostname TEXT NOT NULL,
  prev_status TEXT,
  next_status TEXT NOT NULL,
  prev_key_exchange TEXT,
  next_key_exchange TEXT,
  prev_score REAL,
  next_score REAL,
  summary TEXT NOT NULL,
  detected_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drift_detected ON drift_events(detected_at DESC);
