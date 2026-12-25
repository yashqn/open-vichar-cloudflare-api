-- Open Vichar v4 schema upgrade: Quote Reposts (quoting posts or replies).

ALTER TABLE posts ADD COLUMN quoted_post_id TEXT REFERENCES posts(id) ON DELETE SET NULL;
ALTER TABLE posts ADD COLUMN quoted_comment_id TEXT REFERENCES comments(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_posts_quoted_post ON posts(quoted_post_id) WHERE quoted_post_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_posts_quoted_comment ON posts(quoted_comment_id) WHERE quoted_comment_id IS NOT NULL;
