-- First-party edge analytics events for real-time Admin Portal traffic charts
-- (complements Google Analytics 4 Data API when GA4 secrets are configured).

CREATE TABLE IF NOT EXISTS analytics_events (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  path TEXT NOT NULL,
  source TEXT NOT NULL,
  referrer_host TEXT,
  country TEXT,
  device_type TEXT NOT NULL DEFAULT 'desktop',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_analytics_events_created
  ON analytics_events (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_analytics_events_source
  ON analytics_events (source, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_analytics_events_path
  ON analytics_events (path, created_at DESC);
