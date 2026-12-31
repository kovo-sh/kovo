import type { MigrationContext } from './store-session.ts'

/**
 * Team sign-in tables (Kovo Pro). Additive and idempotent: every store open re-applies them, with no schema version
 * bump. They stay empty in open-source mode. `user_sessions` keeps only the SHA-256 of a session token.
 */
export function installTeamAuthTables(ctx: Pick<MigrationContext, 'client'>): void {
  ctx.client.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY NOT NULL,
      github_user_id INTEGER NOT NULL UNIQUE,
      github_login TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS workspace_memberships (
      user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS workspace_invites (
      id TEXT PRIMARY KEY NOT NULL,
      github_login TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer')),
      invited_by TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      accepted_at INTEGER,
      revoked_at INTEGER
    );
    CREATE UNIQUE INDEX IF NOT EXISTS workspace_invites_open
      ON workspace_invites (github_login COLLATE NOCASE)
      WHERE accepted_at IS NULL AND revoked_at IS NULL;
    CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash TEXT PRIMARY KEY NOT NULL,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS user_sessions_user ON user_sessions (user_id);
  `)
}
