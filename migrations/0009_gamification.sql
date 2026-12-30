-- Gamification schema: XP, streaks, daily check-ins, and task-earned ability badges.

ALTER TABLE users ADD COLUMN xp INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN streak_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN longest_streak_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN last_active_day TEXT;
ALTER TABLE users ADD COLUMN last_checkin_day TEXT;

CREATE TABLE IF NOT EXISTS user_badges (
  user_id TEXT NOT NULL,
  badge_slug TEXT NOT NULL,
  earned_at TEXT NOT NULL,
  PRIMARY KEY (user_id, badge_slug),
  FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_user_badges_user
  ON user_badges (user_id, earned_at DESC);

CREATE INDEX IF NOT EXISTS idx_users_xp
  ON users (xp DESC, created_at ASC);
