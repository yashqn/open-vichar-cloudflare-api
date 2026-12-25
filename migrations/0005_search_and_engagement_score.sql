-- Precomputed engagement_score index for O(log N) Top Posts feed + FTS5 full-text search index.

ALTER TABLE posts ADD COLUMN engagement_score INTEGER NOT NULL DEFAULT 0;

UPDATE posts
SET engagement_score = (likes_count + shares_count * 2 + comments_count * 2);

CREATE INDEX IF NOT EXISTS idx_posts_engagement
  ON posts (engagement_score DESC, created_at DESC, id DESC);

CREATE TRIGGER IF NOT EXISTS trg_posts_engagement_ai
AFTER INSERT ON posts
BEGIN
  UPDATE posts
  SET engagement_score = (NEW.likes_count + NEW.shares_count * 2 + NEW.comments_count * 2)
  WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_posts_engagement_au
AFTER UPDATE OF likes_count, shares_count, comments_count ON posts
BEGIN
  UPDATE posts
  SET engagement_score = (NEW.likes_count + NEW.shares_count * 2 + NEW.comments_count * 2)
  WHERE id = NEW.id;
END;

-- Full-text search index (SQLite FTS5) over post content, auto-synced via triggers.
CREATE VIRTUAL TABLE IF NOT EXISTS posts_fts USING fts5(
  post_id UNINDEXED,
  content,
  tokenize = 'unicode61'
);

DELETE FROM posts_fts;
INSERT INTO posts_fts (post_id, content) SELECT id, content FROM posts;

CREATE TRIGGER IF NOT EXISTS trg_posts_fts_ai
AFTER INSERT ON posts
BEGIN
  INSERT INTO posts_fts (post_id, content) VALUES (NEW.id, NEW.content);
END;

CREATE TRIGGER IF NOT EXISTS trg_posts_fts_ad
AFTER DELETE ON posts
BEGIN
  DELETE FROM posts_fts WHERE post_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_posts_fts_au
AFTER UPDATE OF content ON posts
BEGIN
  DELETE FROM posts_fts WHERE post_id = OLD.id;
  INSERT INTO posts_fts (post_id, content) VALUES (NEW.id, NEW.content);
END;
