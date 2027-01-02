/** Team members, invites and sign-in sessions (Kovo Pro), exposed on the `Store` facade as `store.teamAuth`. */
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import {
  decodeOptionalRow,
  decodeRow,
  decodeRows,
  sqlNullable,
  sqlNumber,
  sqlOneOf,
  sqlText,
} from './decode-row.ts'
import type { RowCodec } from './decode-row.ts'

export const WORKSPACE_ROLES = ['admin', 'member', 'viewer'] as const
export type WorkspaceRole = (typeof WORKSPACE_ROLES)[number]

export interface GithubIdentity {
  /** GitHub's numeric account id: it survives a rename, the login does not. */
  readonly githubUserId: number
  readonly githubLogin: string
}

export interface TeamMember {
  readonly userId: string
  readonly githubLogin: string
  readonly role: WorkspaceRole
  readonly createdAt: number
}

export interface TeamInvite {
  readonly id: string
  readonly githubLogin: string
  readonly role: WorkspaceRole
  readonly invitedBy: string
  readonly createdAt: number
}

export type TeamSignIn =
  | {
      readonly kind: 'signed_in'
      readonly via: 'first_admin' | 'invite' | 'membership'
      readonly member: TeamMember
    }
  | { readonly kind: 'not_invited' }

export interface AuditPageEntry {
  readonly seq: number
  readonly actor: string
  readonly action: string
  readonly resourceKind: string
  readonly resourceId: string | null
  readonly outcome: string
  readonly createdAt: number
}

interface TeamAuthSource {
  readonly client: DatabaseSync
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

const role = sqlOneOf(WORKSPACE_ROLES)
const memberCodec: RowCodec<TeamMember> = {
  source: 'workspace_memberships',
  columns: { userId: sqlText, githubLogin: sqlText, role, createdAt: sqlNumber },
}
const inviteCodec: RowCodec<TeamInvite> = {
  source: 'workspace_invites',
  columns: { id: sqlText, githubLogin: sqlText, role, invitedBy: sqlText, createdAt: sqlNumber },
}
const auditCodec: RowCodec<AuditPageEntry> = {
  source: 'tenant_audit_log',
  columns: {
    seq: sqlNumber,
    actor: sqlText,
    action: sqlText,
    resourceKind: sqlText,
    resourceId: sqlNullable(sqlText),
    outcome: sqlText,
    createdAt: sqlNumber,
  },
}
const countCodec: RowCodec<{ n: number }> = { source: 'team count', columns: { n: sqlNumber } }

const MEMBER_SELECT = `SELECT u.id AS userId, u.github_login AS githubLogin, m.role AS role, m.created_at AS createdAt
  FROM workspace_memberships m JOIN users u ON u.id = m.user_id`
const INVITE_SELECT = `SELECT id, github_login AS githubLogin, role, invited_by AS invitedBy, created_at AS createdAt
  FROM workspace_invites WHERE accepted_at IS NULL AND revoked_at IS NULL`

const hashToken = (token: string): string =>
  createHash('sha256').update(token, 'utf8').digest('hex')

export class TeamAuthRepository {
  private readonly source: TeamAuthSource

  constructor(source: TeamAuthSource) {
    this.source = source
  }

  private get client(): DatabaseSync {
    return this.source.client
  }

  private write<T>(fn: () => T): T {
    return this.source.transaction(fn, { behavior: 'immediate' })
  }

  private count(sql: string): number {
    return decodeRow(countCodec, this.client.prepare(sql).get()).n
  }

  /** False until the first sign-in: whoever holds the local session then still owns the workspace. */
  hasMembers(): boolean {
    return this.count('SELECT count(*) AS n FROM workspace_memberships') > 0
  }

  listMembers(): TeamMember[] {
    return decodeRows(
      memberCodec,
      this.client.prepare(`${MEMBER_SELECT} ORDER BY m.created_at, u.id`).all(),
    )
  }

  listOpenInvites(): TeamInvite[] {
    return decodeRows(
      inviteCodec,
      this.client.prepare(`${INVITE_SELECT} ORDER BY created_at, id`).all(),
    )
  }

  private member(userId: string): TeamMember {
    const row = decodeOptionalRow(
      memberCodec,
      this.client.prepare(`${MEMBER_SELECT} WHERE u.id = ?`).get(userId),
    )
    if (!row) throw new Error('That person is not a member of this workspace.')
    return row
  }

  /** Existing members sign in; the first account of an empty workspace becomes admin; others need an open invite. */
  signIn(identity: GithubIdentity, now: number): TeamSignIn {
    return this.write(() => {
      const known = this.client
        .prepare('SELECT id FROM users WHERE github_user_id = ?')
        .get(identity.githubUserId) as { id: string } | undefined
      const membership = known
        ? decodeOptionalRow(
            memberCodec,
            this.client.prepare(`${MEMBER_SELECT} WHERE u.id = ?`).get(known.id),
          )
        : undefined
      const invite = decodeOptionalRow(
        inviteCodec,
        this.client
          .prepare(`${INVITE_SELECT} AND github_login = ? COLLATE NOCASE`)
          .get(identity.githubLogin),
      )
      const first = !this.hasMembers()
      const grantedRole = first ? 'admin' : invite?.role
      if (!membership && !grantedRole) return { kind: 'not_invited' }

      const userId = known?.id ?? randomUUID()
      this.client
        .prepare(
          `INSERT INTO users (id, github_user_id, github_login, created_at) VALUES (?, ?, ?, ?)
           ON CONFLICT(github_user_id) DO UPDATE SET github_login = excluded.github_login`,
        )
        .run(userId, identity.githubUserId, identity.githubLogin, now)
      if (membership || !grantedRole)
        return { kind: 'signed_in', via: 'membership', member: this.member(userId) }

      this.client
        .prepare('INSERT INTO workspace_memberships (user_id, role, created_at) VALUES (?, ?, ?)')
        .run(userId, grantedRole, now)
      if (invite)
        this.client
          .prepare('UPDATE workspace_invites SET accepted_at = ? WHERE id = ?')
          .run(now, invite.id)
      return {
        kind: 'signed_in',
        via: first ? 'first_admin' : 'invite',
        member: this.member(userId),
      }
    })
  }

  /** Returns the only copy of the session token; the database keeps its hash. */
  createSession(userId: string, now: number, expiresAt: number): string {
    const token = randomBytes(32).toString('hex')
    this.write(() => {
      this.client.prepare('DELETE FROM user_sessions WHERE expires_at <= ?').run(now)
      this.client
        .prepare(
          'INSERT INTO user_sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)',
        )
        .run(hashToken(token), userId, expiresAt, now)
    })
    return token
  }

  /** The current member behind a session token, with the role as it is now. */
  sessionMember(token: string, now: number): TeamMember | null {
    const row = this.client
      .prepare(
        `${MEMBER_SELECT} JOIN user_sessions s ON s.user_id = u.id WHERE s.token_hash = ? AND s.expires_at > ?`,
      )
      .get(hashToken(token), now)
    return decodeOptionalRow(memberCodec, row) ?? null
  }

  deleteSession(token: string): void {
    this.client.prepare('DELETE FROM user_sessions WHERE token_hash = ?').run(hashToken(token))
  }

  /** Sign out every browser except the one holding `keep`. */
  deleteOtherSessions(keep: string | null): void {
    this.client
      .prepare('DELETE FROM user_sessions WHERE token_hash IS NOT ?')
      .run(keep === null ? null : hashToken(keep))
  }

  createInvite(input: {
    githubLogin: string
    role: WorkspaceRole
    invitedBy: string
    now: number
  }): TeamInvite {
    return this.write(() => {
      const same = (login: string) => login.toLowerCase() === input.githubLogin.toLowerCase()
      if (this.listMembers().some(m => same(m.githubLogin))) {
        throw new Error(`@${input.githubLogin} is already a member of this workspace.`)
      }
      if (this.listOpenInvites().some(i => same(i.githubLogin))) {
        throw new Error(
          `@${input.githubLogin} already has an open invite. Revoke it to invite them with another role.`,
        )
      }
      const id = randomUUID()
      this.client
        .prepare(
          'INSERT INTO workspace_invites (id, github_login, role, invited_by, created_at) VALUES (?, ?, ?, ?, ?)',
        )
        .run(id, input.githubLogin, input.role, input.invitedBy, input.now)
      return this.openInvite(id)
    })
  }

  private openInvite(id: string): TeamInvite {
    const row = decodeOptionalRow(
      inviteCodec,
      this.client.prepare(`${INVITE_SELECT} AND id = ?`).get(id),
    )
    if (!row) throw new Error('That invite is no longer open.')
    return row
  }

  revokeInvite(id: string, now: number): TeamInvite {
    return this.write(() => {
      const invite = this.openInvite(id)
      this.client.prepare('UPDATE workspace_invites SET revoked_at = ? WHERE id = ?').run(now, id)
      return invite
    })
  }

  private assertAnotherAdmin(target: TeamMember): void {
    if (target.role !== 'admin') return
    if (this.count("SELECT count(*) AS n FROM workspace_memberships WHERE role = 'admin'") > 1)
      return
    throw new Error(`@${target.githubLogin} is the only admin. Make someone else an admin first.`)
  }

  /** Returns the member as they were before the change. */
  changeRole(userId: string, next: WorkspaceRole): TeamMember {
    return this.write(() => {
      const before = this.member(userId)
      if (next !== 'admin') this.assertAnotherAdmin(before)
      this.client
        .prepare('UPDATE workspace_memberships SET role = ? WHERE user_id = ?')
        .run(next, userId)
      return before
    })
  }

  /** Removes the membership and signs the person out everywhere. */
  removeMember(userId: string): TeamMember {
    return this.write(() => {
      const before = this.member(userId)
      this.assertAnotherAdmin(before)
      this.client.prepare('DELETE FROM user_sessions WHERE user_id = ?').run(userId)
      this.client.prepare('DELETE FROM workspace_memberships WHERE user_id = ?').run(userId)
      return before
    })
  }

  /** Audit entries newest first; `beforeSeq` continues from the last entry of the previous page. */
  auditPage(tenantId: string, beforeSeq: number | null, pageSize: number): AuditPageEntry[] {
    const rows = this.client
      .prepare(
        `SELECT seq, actor, action, resource_kind AS resourceKind, resource_id AS resourceId, outcome,
           created_at AS createdAt
         FROM tenant_audit_log WHERE tenant_id = ? AND (? IS NULL OR seq < ?) ORDER BY seq DESC LIMIT ?`,
      )
      .all(tenantId, beforeSeq, beforeSeq, pageSize)
    return decodeRows(auditCodec, rows)
  }
}
