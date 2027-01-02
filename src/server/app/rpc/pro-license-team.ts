/**
 * Kovo Pro: license activation, GitHub team sign-in, members and invites, and the audit log (`src/actions-pro.ts`), plus
 * `openTeamRequest`, which `scripts/serve.ts` calls to identify and authorize every request.
 */
import type { RunCommand } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { GITHUB_AUTH_BUDGET } from '../../core/budgets/run-safety-budgets-github-auth.ts'
import { activateLicense, licenseAllows, licenseRequiresTeam, readLicense } from '../../license.ts'
import type { LicenseOptions, LicenseState } from '../../license.ts'
import { DEFAULT_GITHUB_API_BASE_URL, GITHUB_VCS_PROVIDER } from '../../remediation/index.ts'
import type { PollGithubDeviceFlowResult, VcsProvider } from '../../remediation/index.ts'
import { githubEndpoint } from '../../remediation/github-endpoints.ts'
import type { GithubIdentity, TeamMember, WorkspaceRole } from '../../storage/repos/team-auth.ts'
import type { AppendTenantAuditLogInput } from '../../storage/store-session-types.ts'
import type { Store } from '../../store.ts'
import { createActionContext, currentRequestScope } from '../action-context.ts'
import type { ActionContext, RequestScope } from '../action-context.ts'
import { accessDenial, requestOperation, runCommandDenial } from '../rbac.ts'
import type { Operation, RequestActor, RunScopeFacts } from '../rbac.ts'

const TENANT = 'default'
const AUDIT_PAGE_ROWS = 100
const SESSION_COOKIE = 'kovo_user'
const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000
/** A GitHub login is one plain URL path segment (`github.com/<login>`), so it never holds a space, slash or `@`. */
const isGithubLogin = (text: string): boolean => text !== '' && encodeURIComponent(text) === text

export interface TeamAuthOptions {
  /** Replaces the pinned license signing keys (tests). */
  readonly licensePublicKeys?: Readonly<Record<string, string>>
  readonly githubBaseUrl?: string
  readonly githubApiBaseUrl?: string
  readonly now?: () => number
}

export interface TeamRequestInput {
  readonly store: Store
  readonly options: TeamAuthOptions
  readonly method: string
  /** The path the router uses, from `readRequestPath`. */
  readonly pathname: string
  /** False for a path the router and this check could read differently. A team workspace refuses it. */
  readonly decodable: boolean
  readonly origin: string
  readonly cookieHeader: string | undefined
}

interface RequestDenial {
  readonly status: 400 | 401 | 403
  readonly message: string
}

export interface TeamRequest {
  readonly actor: RequestActor
  /** Null when allowed, else the HTTP status and the sentence to show. */
  readonly denial: RequestDenial | null
  readonly scope: RequestScope
  /** `Set-Cookie` values the handler produced; read them after it has finished. */
  readonly cookies: readonly string[]
  readonly signIn: Pick<VcsProvider, 'startDeviceFlow' | 'pollDeviceFlow'>
  /** Sign out every other browser of every member. */
  readonly endOtherSessions: () => void
}

type AuditEntry = Omit<AppendTenantAuditLogInput, 'tenantId' | 'actor'>

/** Names without a login contain a space, so no GitHub account can be mistaken for them. */
function actorName(actor: RequestActor): string {
  switch (actor.kind) {
    case 'member':
      return actor.member.githubLogin
    case 'anonymous':
      return 'not signed in'
    case 'local_owner':
    case 'unclaimed':
      return 'local owner'
    default:
      return assertNever(actor, 'Unexpected request actor')
  }
}

function audit(store: Store, actor: RequestActor, entry: AuditEntry): void {
  store.appendTenantAuditLog({ tenantId: TENANT, actor: actorName(actor), ...entry })
}

/**
 * A member, by Kovo user id. Older `team.sign_in` rows hold the GitHub number under this kind; they stay, because the
 * hash chain covers them.
 */
function userResource(member: TeamMember) {
  return { resourceKind: 'user', resourceId: member.userId }
}

/** A GitHub account that is not a member, by GitHub's number. */
function githubAccountResource(identity: GithubIdentity) {
  return { resourceKind: 'github_account', resourceId: String(identity.githubUserId) }
}

function cookieValue(header: string | undefined, name: string): string | null {
  const pair = header
    ?.split(';')
    .map(part => part.trim())
    .find(part => part.startsWith(`${name}=`))
  return pair?.slice(name.length + 1) || null
}

/**
 * `SameSite=Lax`, like the local session: a link in Slack or an email opens the page signed in, and the browser withholds
 * the cookie from cross-site POSTs, fetches and frames. `isAllowedRequestSite` rejects those on the server as well.
 */
function sessionCookie(value: string, maxAgeSec: number, origin: string): string {
  const secure = origin.startsWith('https:') ? '; Secure' : ''
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure}`
}

function identify(
  store: Store,
  license: LicenseState,
  token: string | null,
  now: number,
): RequestActor {
  if (!licenseRequiresTeam(license)) return { kind: 'local_owner' }
  const member = token ? store.teamAuth.sessionMember(token, now) : null
  if (member) return { kind: 'member', member }
  return store.teamAuth.hasMembers() ? { kind: 'anonymous' } : { kind: 'unclaimed' }
}

function identifyRequest(input: Pick<TeamRequestInput, 'store' | 'options' | 'cookieHeader'>) {
  const { store, options } = input
  const now = options.now ?? Date.now
  const token = cookieValue(input.cookieHeader, SESSION_COOKIE)
  const license: LicenseOptions = {
    ...(options.licensePublicKeys ? { publicKeys: options.licensePublicKeys } : {}),
    nowSec: Math.floor(now() / 1000),
  }
  return { now, token, license, actor: identify(store, readLicense(store, license), token, now()) }
}

/** Who is asking, without deciding or auditing anything. */
export function teamRequestActor(
  input: Pick<TeamRequestInput, 'store' | 'options' | 'cookieHeader'>,
): RequestActor {
  return identifyRequest(input).actor
}

const UNREADABLE_ADDRESS: Operation = {
  name: 'unreadable_address',
  permission: 'administer',
  audit: 'boundary',
}

function requestDenial(actor: RequestActor, operation: Operation): RequestDenial | null {
  if (operation === UNREADABLE_ADDRESS && actor.kind !== 'local_owner')
    return { status: 400, message: 'Kovo cannot read this address. Check the link and try again.' }
  const message = accessDenial(actor, operation.permission)
  return message === null ? null : { status: actor.kind === 'anonymous' ? 401 : 403, message }
}

/** Identify who is asking and decide whether they may, before any handler runs. */
export function openTeamRequest(input: TeamRequestInput): TeamRequest {
  const { store, options, method, pathname, decodable, origin } = input
  const { now, token, license, actor } = identifyRequest(input)
  const operation = decodable ? requestOperation(method, pathname) : UNREADABLE_ADDRESS
  const denial = requestDenial(actor, operation)
  auditRequest(store, actor, operation, denial, method)

  const cookies: string[] = []
  const signIn = teamSignIn(store, options, now, sessionToken => {
    cookies.push(sessionCookie(sessionToken, SESSION_TTL_MS / 1000, origin))
  })
  const signedOut = actor.kind === 'anonymous' || actor.kind === 'unclaimed'
  const scope: RequestScope = {
    actor,
    license,
    endSession: () => {
      if (token) store.teamAuth.deleteSession(token)
      cookies.push(sessionCookie('', 0, origin))
    },
    bind: base =>
      createActionContext({
        execution: base.execution,
        store: () =>
          actor.kind === 'member' && operation.name === 'commandRun'
            ? commandStore(store, actor)
            : store,
        vcs: signedOut ? { ...base.vcs, ...signIn } : base.vcs,
      }),
  }
  const endOtherSessions = () => store.teamAuth.deleteOtherSessions(token)
  return { actor, denial, scope, cookies, signIn, endOtherSessions }
}

function auditRequest(
  store: Store,
  actor: RequestActor,
  operation: Operation,
  denial: RequestDenial | null,
  method: string,
): void {
  if (actor.kind === 'local_owner') return
  const entry = { action: `action.${operation.name}`, resourceKind: 'workspace' }
  if (denial === null) {
    if (operation.audit === 'boundary') audit(store, actor, { ...entry, outcome: 'allowed' })
    return
  }
  // A signed-out browser's page loads are not access attempts worth a permanent entry; its mutations are.
  if (actor.kind === 'member' || method !== 'GET') {
    audit(store, actor, {
      ...entry,
      action: 'rbac.denied',
      resourceId: operation.name,
      outcome: 'denied',
    })
  }
}

function runScopeFacts(store: Store, runId: string): RunScopeFacts {
  const run = store.run(runId)
  const project = store.project(run.projectId)
  const originOf = (assetId: string) => run.candidates.find(asset => asset.id === assetId)?.origin
  const approved = run.approved.map(originOf).filter(origin => origin !== undefined)
  return {
    projectOrigins: new Set([...project.seeds, ...project.defaultScope, ...approved]),
    originOf,
  }
}

/** The store as `commandRun` sees it: each run command is checked and audited under its own name before it applies. */
function commandStore(store: Store, actor: RequestActor): Store {
  const command: Store['command'] = (input: RunCommand, ...rest) => {
    const denial = runCommandDenial(actor, input, () => runScopeFacts(store, input.runId))
    const entry = { runId: input.runId, resourceKind: 'run', resourceId: input.runId }
    if (denial) {
      audit(store, actor, {
        ...entry,
        action: 'rbac.denied',
        outcome: 'denied',
        detail: { command: input.action },
      })
      throw new Error(denial)
    }
    const result = store.command(input, ...rest)
    audit(store, actor, {
      ...entry,
      action: input.action === 'retest_finding' ? 'run.verify_fix' : `run.${input.action}`,
      outcome: 'allowed',
      ...(input.action === 'retest_finding' ? { detail: { findingId: input.findingId } } : {}),
    })
    return result
  }
  return new Proxy(store, {
    get(target, property) {
      if (property === 'command') return command
      const value: unknown = Reflect.get(target, property, target)
      return typeof value === 'function' ? value.bind(target) : value
    },
  })
}

// --- GitHub sign-in ---

function accessTokenIn(body: string): string | null {
  try {
    const parsed = JSON.parse(body) as { access_token?: unknown } | null
    return typeof parsed?.access_token === 'string' && parsed.access_token
      ? parsed.access_token
      : null
  } catch {
    return null // not JSON: the connector reports the upstream error itself
  }
}

async function fetchGithubIdentity(token: string, apiBaseUrl: string): Promise<GithubIdentity> {
  const res = await fetch(githubEndpoint(apiBaseUrl, '/user'), {
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Kovo/2 team sign-in',
    },
    signal: AbortSignal.timeout(GITHUB_AUTH_BUDGET.requestTimeoutMs),
  })
  if (!res.ok) throw new Error(`GitHub could not confirm your account (HTTP ${res.status}).`)
  const user = (await res.json()) as { id?: unknown; login?: unknown } | null
  if (
    !Number.isSafeInteger(user?.id) ||
    typeof user?.login !== 'string' ||
    !isGithubLogin(user.login)
  ) {
    throw new Error('GitHub returned an account without a valid id and login.')
  }
  return { githubUserId: user.id as number, githubLogin: user.login }
}

/**
 * The connector's device flow, used only to learn who the visitor is. The fetch wrapper takes the access token out of
 * GitHub's answer before the connector sees it, so the connector cannot save it over the workspace's own GitHub
 * connection. The token lives in one local variable until `/user` has answered.
 */
function teamSignIn(
  store: Store,
  options: TeamAuthOptions,
  now: () => number,
  startSession: (token: string) => void,
): Pick<VcsProvider, 'startDeviceFlow' | 'pollDeviceFlow'> {
  const apiBaseUrl = options.githubApiBaseUrl ?? DEFAULT_GITHUB_API_BASE_URL

  // A visitor's own client id is ignored: the connector would save it as the workspace's.
  const startDeviceFlow: VcsProvider['startDeviceFlow'] = () =>
    GITHUB_VCS_PROVIDER.startDeviceFlow({
      dataDir: store.directory,
      apiBaseUrl,
      ...(options.githubBaseUrl ? { githubBaseUrl: options.githubBaseUrl } : {}),
    })

  const pollDeviceFlow = async (flowId: string): Promise<PollGithubDeviceFlowResult> => {
    let accessToken: string | null = null
    const withholdToken: typeof fetch = async (input, init) => {
      const res = await fetch(input, init)
      const body = await res.text()
      accessToken = res.ok ? accessTokenIn(body) : null
      if (accessToken) return Response.json({ error: 'access_denied' }) // ends the connector's flow
      return new Response(body || null, {
        status: res.status,
        headers: { 'content-type': 'application/json' },
      })
    }
    const polled = await GITHUB_VCS_PROVIDER.pollDeviceFlow(flowId, {
      dataDir: store.directory,
      fetchImpl: withholdToken,
    })
    if (!accessToken) return polled

    let identity: GithubIdentity
    try {
      identity = await fetchGithubIdentity(accessToken, apiBaseUrl)
    } catch (error) {
      const reason =
        error instanceof Error ? error.message : 'GitHub could not confirm your account.'
      return { status: 'denied', error: `${reason} Start sign-in again.` }
    }
    return completeSignIn(store, identity, now(), startSession)
  }
  return { startDeviceFlow, pollDeviceFlow }
}

function completeSignIn(
  store: Store,
  identity: GithubIdentity,
  now: number,
  startSession: (token: string) => void,
): PollGithubDeviceFlowResult {
  const { githubLogin } = identity
  const entry = { tenantId: TENANT, actor: githubLogin, action: 'team.sign_in' }
  const token = store.transaction(
    () => {
      const result = store.teamAuth.signIn(identity, now)
      if (result.kind === 'not_invited') {
        store.appendTenantAuditLog({
          ...entry,
          ...githubAccountResource(identity),
          outcome: 'denied',
          detail: { reason: 'not_invited' },
        })
        return null
      }
      const { via, member } = result
      store.appendTenantAuditLog({
        ...entry,
        ...userResource(member),
        outcome: 'allowed',
        detail: { via, role: member.role },
      })
      return store.teamAuth.createSession(member.userId, now, now + SESSION_TTL_MS)
    },
    { behavior: 'immediate' },
  )
  if (!token) {
    return {
      status: 'denied',
      error: `Not invited to this workspace. Ask an admin to invite @${githubLogin}.`,
    }
  }
  startSession(token)
  return {
    status: 'authorized',
    login: githubLogin,
    authKind: 'github_app_device',
    repoCount: null,
    expiresAt: null,
    accountStatus: GITHUB_VCS_PROVIDER.authStatus(store.directory),
  }
}

// --- Settings handlers ---

function requestInfo(store: Store): {
  actor: RequestActor
  options: LicenseOptions
  license: LicenseState
} {
  const scope = currentRequestScope()
  const options = scope?.license ?? {}
  return {
    actor: scope?.actor ?? { kind: 'local_owner' },
    options,
    license: readLicense(store, options),
  }
}

/** Invites and role changes need a license that is active now. Removing access never does. */
function requireTeamWrites(license: LicenseState): void {
  if (licenseAllows(license, 'team_auth')) return
  throw new Error(
    license.kind === 'expired'
      ? 'License expired. Paste a renewed key in Settings → License.'
      : 'Team access needs a Kovo Pro license. Add a key in Settings → License.',
  )
}

function getWorkspaceAccess({ store }: ActionContext) {
  const { actor, license } = requestInfo(store())
  return { actor, license }
}

function activateLicenseKey({ store }: ActionContext, data: { key: string }) {
  const db = store()
  const { actor, options } = requestInfo(db)
  const result = activateLicense(db, data.key, options)
  if (result.kind === 'invalid') {
    audit(db, actor, {
      action: 'license.rejected',
      resourceKind: 'license',
      outcome: 'denied',
      detail: { reason: result.code },
    })
    throw new Error(result.message)
  }
  const { id, org, plan, exp } = result.claims
  audit(db, actor, {
    action: 'license.activated',
    resourceKind: 'license',
    resourceId: id,
    outcome: 'allowed',
    detail: { org, plan, exp },
  })
  return { kind: result.kind }
}

function listTeam({ store }: ActionContext) {
  const { teamAuth } = store()
  return { members: teamAuth.listMembers(), invites: teamAuth.listOpenInvites() }
}

/** Apply a team change and its audit entry together, so neither exists without the other. */
function changeTeam(
  db: Store,
  change: (actor: RequestActor, license: LicenseState) => AuditEntry,
): void {
  const { actor, license } = requestInfo(db)
  db.transaction(() => audit(db, actor, change(actor, license)), { behavior: 'immediate' })
}

function inviteMember(ctx: ActionContext, data: { githubLogin: string; role: WorkspaceRole }) {
  const db = ctx.store()
  const githubLogin = data.githubLogin.startsWith('@')
    ? data.githubLogin.slice(1)
    : data.githubLogin
  if (!isGithubLogin(githubLogin)) throw new Error('Enter a GitHub username, for example octocat.')
  changeTeam(db, (actor, license) => {
    requireTeamWrites(license)
    const invite = db.teamAuth.createInvite({
      githubLogin,
      role: data.role,
      invitedBy: actorName(actor),
      now: Date.now(),
    })
    return {
      action: 'team.invite_created',
      resourceKind: 'invite',
      resourceId: invite.githubLogin,
      outcome: 'allowed',
      detail: { role: invite.role },
    }
  })
  return listTeam(ctx)
}

function revokeInvite(ctx: ActionContext, data: { inviteId: string }) {
  const db = ctx.store()
  changeTeam(db, () => {
    const invite = db.teamAuth.revokeInvite(data.inviteId, Date.now())
    return {
      action: 'team.invite_revoked',
      resourceKind: 'invite',
      resourceId: invite.githubLogin,
      outcome: 'allowed',
    }
  })
  return listTeam(ctx)
}

function changeMemberRole(ctx: ActionContext, data: { userId: string; role: WorkspaceRole }) {
  const db = ctx.store()
  changeTeam(db, (_actor, license) => {
    requireTeamWrites(license)
    const before = db.teamAuth.changeRole(data.userId, data.role)
    return {
      action: 'team.role_changed',
      resourceKind: 'member',
      resourceId: before.githubLogin,
      outcome: 'allowed',
      detail: { from: before.role, to: data.role },
    }
  })
  return listTeam(ctx)
}

function removeMember(ctx: ActionContext, data: { userId: string }) {
  const db = ctx.store()
  changeTeam(db, () => {
    const before = db.teamAuth.removeMember(data.userId)
    return {
      action: 'team.member_removed',
      resourceKind: 'member',
      resourceId: before.githubLogin,
      outcome: 'allowed',
    }
  })
  return listTeam(ctx)
}

function signOut({ store }: ActionContext) {
  const db = store()
  const { actor } = requestInfo(db)
  if (actor.kind === 'member') {
    audit(db, actor, {
      action: 'team.sign_out',
      ...userResource(actor.member),
      outcome: 'allowed',
    })
  }
  currentRequestScope()?.endSession()
  return { signedOut: true }
}

/** Reading stays available after the license expires; only open-source mode has no audit log page. */
function readAuditLog({ store }: ActionContext, data: { beforeSeq: number | null }) {
  const db = store()
  const { license } = requestInfo(db)
  if (license.kind === 'oss') return { kind: 'locked' as const }
  const rows = db.teamAuth.auditPage(TENANT, data.beforeSeq, AUDIT_PAGE_ROWS + 1)
  const entries = rows.slice(0, AUDIT_PAGE_ROWS)
  return {
    kind: 'entries' as const,
    entries,
    olderThanSeq: rows.length > entries.length ? (entries.at(-1)?.seq ?? null) : null,
    chain: db.verifyTenantAuditLogChain(TENANT),
  }
}

/** Handler table backing the server functions; each entry is `(ctx: ActionContext, data)` (or a subset). */
export const proLicenseTeamRpc = Object.freeze({
  getWorkspaceAccess,
  activateLicenseKey,
  listTeam,
  inviteMember,
  revokeInvite,
  changeMemberRole,
  removeMember,
  signOut,
  readAuditLog,
})
