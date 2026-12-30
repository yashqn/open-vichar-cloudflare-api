-- Invite-Only Access & Waitlist schema:
-- Public to Read, Invite-Only to Join, with admin-configurable daily member invite limits.

ALTER TABLE users ADD COLUMN invited_by_user_id TEXT;
ALTER TABLE users ADD COLUMN invite_code_used TEXT;
ALTER TABLE oauth_states ADD COLUMN invite_code TEXT;

CREATE TABLE IF NOT EXISTS invite_codes (
  code TEXT PRIMARY KEY,
  creator_user_id TEXT,
  is_admin_code INTEGER NOT NULL DEFAULT 0,
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  target_email TEXT,
  note TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  FOREIGN KEY (creator_user_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_invite_codes_creator_day
  ON invite_codes (creator_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS invite_redemptions (
  id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  redeemed_by_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (code) REFERENCES invite_codes (code) ON DELETE CASCADE,
  FOREIGN KEY (redeemed_by_user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_invite_redemptions_code
  ON invite_redemptions (code, created_at DESC);

CREATE TABLE IF NOT EXISTS waitlist_entries (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  email_lower TEXT NOT NULL UNIQUE,
  note TEXT,
  country TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  invite_code TEXT,
  reviewed_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waitlist_status
  ON waitlist_entries (status, created_at DESC);

INSERT OR IGNORE INTO platform_settings (key, value, updated_at)
VALUES ('invite_only_enabled', '1', datetime('now'));

INSERT OR IGNORE INTO platform_settings (key, value, updated_at)
VALUES ('invites_per_day_regular', '3', datetime('now'));

INSERT OR IGNORE INTO platform_settings (key, value, updated_at)
VALUES ('invites_per_day_verified', '7', datetime('now'));
