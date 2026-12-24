-- Open Vichar v2 schema upgrades:
-- 1. Track verified_at timestamp when blue verification checkmarks are granted.
-- 2. Support reposting and bookmarking (saving) replies (comments).

ALTER TABLE users ADD COLUMN verified_at TEXT;
UPDATE users SET verified_at = updated_at WHERE is_verified = 1 AND verified_at IS NULL;

ALTER TABLE comments ADD COLUMN shares_count INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS comment_reposts (
  comment_id TEXT NOT NULL REFERENCES comments(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (comment_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_comment_reposts_user_created ON comment_reposts(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS comment_bookmarks (
  comment_id TEXT NOT NULL REFERENCES comments(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (comment_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_comment_bookmarks_user_created ON comment_bookmarks(user_id, created_at DESC);
