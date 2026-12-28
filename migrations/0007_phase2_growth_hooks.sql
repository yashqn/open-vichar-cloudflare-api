-- Phase 2 Growth Hooks schema:
-- 1. Optional single image attachment per post (backed by Cloudflare R2)
-- 2. Indexed #hashtag lookup table for topic discovery
-- 3. Platform settings key-value store (Admin-curated Vichar of the Week)

ALTER TABLE posts ADD COLUMN image_url TEXT;

CREATE TABLE IF NOT EXISTS post_hashtags (
  post_id TEXT NOT NULL,
  tag_lower TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (post_id, tag_lower),
  FOREIGN KEY (post_id) REFERENCES posts (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_post_hashtags_tag
  ON post_hashtags (tag_lower, created_at DESC, post_id DESC);

CREATE TABLE IF NOT EXISTS platform_settings (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at TEXT NOT NULL
);
