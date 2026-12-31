/** Drizzle tables of Kovo Pro team sign-in. `store-facade-migrations-team.ts` owns the DDL they mirror. */
import { sql } from 'drizzle-orm'
import { index, integer, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'

const roles = ['admin', 'member', 'viewer'] as const

export const users = sqliteTable('users', {
  id: text('id').primaryKey().notNull(),
  githubUserId: integer('github_user_id').notNull().unique(),
  githubLogin: text('github_login').notNull(),
  createdAt: integer('created_at').notNull(),
})

export const workspaceMemberships = sqliteTable('workspace_memberships', {
  userId: text('user_id')
    .primaryKey()
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  role: text('role', { enum: roles }).notNull(),
  createdAt: integer('created_at').notNull(),
})

export const workspaceInvites = sqliteTable(
  'workspace_invites',
  {
    id: text('id').primaryKey().notNull(),
    githubLogin: text('github_login').notNull(),
    role: text('role', { enum: roles }).notNull(),
    invitedBy: text('invited_by').notNull(),
    createdAt: integer('created_at').notNull(),
    acceptedAt: integer('accepted_at'),
    revokedAt: integer('revoked_at'),
  },
  // The DDL also makes this index case-insensitive (`COLLATE NOCASE`).
  table => [
    uniqueIndex('workspace_invites_open')
      .on(table.githubLogin)
      .where(sql`accepted_at IS NULL AND revoked_at IS NULL`),
  ],
)

export const userSessions = sqliteTable(
  'user_sessions',
  {
    tokenHash: text('token_hash').primaryKey().notNull(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    expiresAt: integer('expires_at').notNull(),
    createdAt: integer('created_at').notNull(),
  },
  table => [index('user_sessions_user').on(table.userId)],
)
