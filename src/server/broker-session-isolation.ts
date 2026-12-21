import { createHash } from 'node:crypto'
import { frameForSessionOrigin, resolveRunPersonas } from './boundary/custody/vault.ts'
import type { MintedPersonaSession, PersonaCookieRecord } from './boundary/custody/vault.ts'
import { getPrincipalCustodyStore } from './boundary/custody/principal.ts'
import { isTrustworthyCookieOrigin } from './boundary/custody/vault-bundle.ts'
import { cookiePathMatches, type StoredCookieHostScope, storedCookieHostAdmits } from './core/http/cookie-scope.ts'
import type { NamedSecret } from './redact.ts'
import type { RuntimeHostCookieSlotSwap } from './core/ports/kovo-scan-runtime-http.ts'
import type { BoundaryStore as Store } from './core/ports/boundary-storage.ts'
import { classifyPrincipalBinding, samePrincipal, sessionScopeKey, sessionScopeOf } from './core/auth/principal-binding.ts'
import type { PrincipalBinding } from './core/auth/principal-binding.ts'
import {
  mintSessionGeneration,
  type SessionGeneration,
  sessionOwnSecrets,
} from './boundary/transport/broker-session-generations.ts'

export interface IsolatedPersonaSession {
  headers: Record<string, string>
  cookies?: Record<string, string>
  /** Credential values the login's own response produced beyond `headers` (`MintedPersonaSession.scrubTokens`). */
  loginResponseValues?: readonly string[]
}

export interface MintIsolatedSessionInput {
  runId: string
  personaHandle: string
  sessionKey: string
  origin?: string
}

export type MintIsolatedSessionHandler = (
  input: MintIsolatedSessionInput,
) => Promise<IsolatedPersonaSession | null>

export interface CachedIsolatedSession {
  headers: Record<string, string>
  mintedAt: number
}

/**
 * One isolated-session lookup: `fresh` = this call minted it (a new login that may evict the shared session);
 * `generation` = the frozen login generation the headers belong to (`broker-session-generations.ts`).
 */
export type IsolatedSessionLookup = CachedIsolatedSession & {
  readonly fresh: boolean
  readonly generation: SessionGeneration
}

/**
 * Outcome of one isolated-session mint: a usable `session`, a persona the handler `unisolatable` declares it cannot
 * isolate (it returned no usable credential: the shared session stays authoritative), or a login that THREW
 * (`mint_failed`, with its error class) and must never be confused with the shared session.
 */
export type IsolatedSessionMintOutcome =
  | { readonly kind: 'session'; readonly lookup: IsolatedSessionLookup }
  | { readonly kind: 'unisolatable' }
  | { readonly kind: 'mint_failed'; readonly error: string }

/** A cached isolated session plus the principal its minted wire credential binds (never leaves the cache). */
type StoredIsolatedSession = CachedIsolatedSession & {
  readonly principal: Extract<PrincipalBinding, { readonly kind: 'authenticated' }>
  readonly generation: SessionGeneration
}

/** Settled single-flight mint (cached on `session` only). */
type SettledIsolatedMint =
  | { readonly kind: 'session'; readonly entry: StoredIsolatedSession }
  | { readonly kind: 'unisolatable' }
  | { readonly kind: 'mint_failed'; readonly error: string }

function mintErrorClass(error: unknown): string {
  if (error instanceof Error) return `${error.name}: ${error.message}`
  return String(error)
}

function lookupOutcome(settled: SettledIsolatedMint, fresh: boolean): IsolatedSessionMintOutcome {
  if (settled.kind !== 'session') return settled
  const { entry } = settled
  return { kind: 'session', lookup: { headers: { ...entry.headers }, mintedAt: entry.mintedAt, fresh, generation: entry.generation } }
}

/** A login this resolution minted for an isolated session: drives the one-GET `SessionConcurrencyMode` probe. */
export interface IsolatedFreshMint {
  readonly origin: string
  readonly startedAt: number
  readonly headers: Record<string, string>
}

export interface IsolatedPersonaTarget {
  storage: Store
  projectId: string
  personaId: string
}

const DEFAULT_MAX_ISOLATED_SESSIONS_PER_RUN = 64
const DEFAULT_MAX_ISOLATED_SESSION_RUNS = 64

/**
 * Run-scoped `PersonaSessionKeeper` key of ONE persona session: the shared run-wide session and every distinct isolated
 * session (`resolveIsolatedSessionKey`) get disjoint health + single-flight state, so a shared re-auth and an isolated
 * re-mint (or two isolated re-mints) never coalesce and hand one arm's refreshed credential to another. The `runKey\0`
 * prefix is kept so `PersonaSessionKeeper.disposeRun` still releases every session of the run.
 */
export function personaSessionKeeperKey(runKey: string, personaHandle: string, isolatedKey: string | null): string {
  return isolatedKey ? `${runKey}\0${personaHandle}\0isolated\0${isolatedKey}` : `${runKey}\0${personaHandle}\0shared`
}

/**
 * Round-scoped jar handle of a caller round key (`explore:3`, `r1:7`): a `round_jar` `SessionScope` (`jar-<28 hex>`,
 * within `/^[a-z0-9_-]{1,32}$/`). The jar is a clone of its persona's baseline jar, so Set-Cookie / CSRF state stays
 * inside the round, but it rides the persona's EXISTING upstream session: it never replays the target's login. A fresh
 * login per round exhausted target login rate limits (HTTP 429 -> `isolated_session_mint_failed`) and could evict the
 * shared single-session login.
 */
export function roundJarSessionHandle(roundKey: string): string {
  return sessionScopeKey({ kind: 'round_jar', jarId: roundJarIdOf(roundKey) })
}

function roundJarIdOf(roundKey: string): string {
  if (roundKey.trim().length === 0) throw new TypeError('round session key must be a non-empty string.')
  return createHash('shake256', { outputLength: 14 }).update(roundKey).digest('hex')
}

/**
 * Class of a round's ephemeral anonymous jar: `control` (the anonymous control's anti-forgery surface, warmed before the
 * round's window opens), `unarmed` (the anonymous control's jar once its origin's warm-up armed no anti-forgery pair:
 * no warm-up hop ever rode it, so none of the cookies that warm-up collected ride the control) and `closure` (a
 * credential-free redirect closure: only the cookies its `Location` hop sets).
 */
export type RoundEphemeralJarClass = 'control' | 'unarmed' | 'closure'

export const ROUND_EPHEMERAL_JAR_CLASSES: readonly RoundEphemeralJarClass[] = ['control', 'unarmed', 'closure']

/**
 * The round session key of `roundKey`'s ephemeral `jarClass` jar (distinct per class, derived only from the round). The
 * class leads the key, so even an `upstream_login` round's control jar resolves as a plain round jar (never a login).
 */
export function roundEphemeralJarSessionKey(roundKey: string, jarClass: RoundEphemeralJarClass): string {
  if (roundKey.trim().length === 0) throw new TypeError('round session key must be a non-empty string.')
  return `jar:${jarClass}\0${roundKey}`
}

/** The class of a raw {@link roundEphemeralJarSessionKey} key (`null`: any other session key). */
function ephemeralJarClassOfKey(sessionKey: string): RoundEphemeralJarClass | null {
  for (const c of ROUND_EPHEMERAL_JAR_CLASSES) {
    const prefix = `jar:${c}\0`
    if (sessionKey.startsWith(prefix) && sessionKey.slice(prefix.length).trim().length > 0) return c
  }
  return null
}

/**
 * DJ-7 S2: the broker handle of a round-ephemeral jar key, a `round_jar` scope whose jar id leads with its class
 * (`jar-control-<20 hex>` / `jar-unarmed-<20 hex>` / `jar-closure-<20 hex>`, within `/^[a-z0-9_-]{1,32}$/`). A hashed round jar id is pure hex,
 * so the class prefix never collides with one: the broker reads a host-minted ephemeral jar off the handle alone.
 */
function ephemeralJarBrokerHandle(sessionKey: string, jarClass: RoundEphemeralJarClass): string {
  const digest = createHash('shake256', { outputLength: 10 }).update(sessionKey).digest('hex')
  return sessionScopeKey({ kind: 'round_jar', jarId: `${jarClass}-${digest}` })
}

/**
 * DJ-7 S2: whether `session` names a host-minted round-ephemeral `control` / `closure` jar, as its raw round key
 * ({@link roundEphemeralJarSessionKey}) or as the broker handle {@link roundSessionBrokerHandle} maps it to.
 */
export function isRoundEphemeralJarSession(session: string | undefined): boolean {
  if (session === undefined) return false
  if (ephemeralJarClassOfKey(session) !== null) return true
  const scope = sessionScopeOf(session)
  if (scope?.kind !== 'round_jar') return false
  return ROUND_EPHEMERAL_JAR_CLASSES.some(c => {
    const digest = scope.jarId.startsWith(`${c}-`) ? scope.jarId.slice(c.length + 1) : ''
    return digest.length === 20 && [...digest].every(ch => '0123456789abcdef'.includes(ch))
  })
}

/**
 * The round's frozen readback jar key (a `frozen_jar` `SessionScope`, `frz-<28 hex>`, its own broker handle): per
 * persona, a clone of that persona's baseline jar on first use (riding its existing upstream session, like a round jar)
 * that never absorbs a response's `Set-Cookie` / anti-forgery carrier. Repeated reads of one persona on it present ONE
 * credential snapshot, however the server rotates its cookies; the round's own writes never touch it. Released with the
 * round (`roundEphemeralJarSessionKeys`).
 */
export function roundReadbackJarSessionKey(roundKey: string): string {
  return sessionScopeKey({ kind: 'frozen_jar', jarId: roundJarIdOf(roundKey) })
}

/**
 * An `upstream_login` `SessionScope` key of a round that needs its OWN upstream login (it ends / revokes a session as
 * evidence, so the shared persona session must survive it). Its broker handle is an explicit isolated session.
 */
export function upstreamLoginSessionKey(roundKey: string): string {
  if (roundKey.trim().length === 0) throw new TypeError('round session key must be a non-empty string.')
  return sessionScopeKey({ kind: 'upstream_login', origin: roundKey })
}

export function isUpstreamLoginSessionKey(sessionKey: string): boolean {
  return sessionScopeOf(sessionKey)?.kind === 'upstream_login'
}

/**
 * Broker handle of an explicit isolated session key: a deterministic 32-hex digest, so any key maps onto the broker's
 * handle alphabet and distinct keys never share a session. Resolves as an isolated upstream login (never `jar-`).
 */
export function brokerSessionHandle(session: string): string {
  if (session.trim().length === 0) throw new TypeError('session key must be a non-empty string.')
  return createHash('shake256', { outputLength: 16 }).update(session).digest('hex')
}

/**
 * THE broker session handle of a prove-host round key, shared by every prove transport (live seam, Verify-Fix replay
 * retest, Gate-6 retest) so a retest re-settles under the same session semantics as confirmation: a round-scoped
 * cookie/CSRF jar riding the persona's existing session (`explore:3`, `r1:7`; zero upstream logins), a round's frozen
 * readback jar key as is, or, for an `upstreamLoginSessionKey`, an explicit isolated session that mints its own login.
 * Round-end jar release resolves it too.
 */
export function roundSessionBrokerHandle(sessionKey: string): string {
  if (isUpstreamLoginSessionKey(sessionKey)) return brokerSessionHandle(sessionKey)
  const ephemeral = ephemeralJarClassOfKey(sessionKey)
  if (ephemeral !== null) return ephemeralJarBrokerHandle(sessionKey, ephemeral)
  // A frozen readback jar key already is a broker handle (`roundReadbackJarSessionKey`).
  return sessionScopeOf(sessionKey)?.kind === 'frozen_jar' ? sessionKey : roundJarSessionHandle(sessionKey)
}

/**
 * DJ-AFL S2.5: the broker fields of a prove hop's host cookie slot swap (`{}`: none), its frozen fork source mapped
 * onto the same broker handle as the source hop's own session ({@link roundSessionBrokerHandle}). Every prove transport
 * (live seam, Verify-Fix replay retest, Gate-6 retest) maps it here.
 */
export function hostCookieSlotSwapBrokerFields(swap: RuntimeHostCookieSlotSwap | undefined): {
  readonly hostCookieSlotSwap?: { readonly name: string; readonly value: string }
  readonly frozenForkFromJarId?: string
} {
  if (swap === undefined) return {}
  return {
    hostCookieSlotSwap: { name: swap.name, value: swap.value },
    frozenForkFromJarId: roundSessionBrokerHandle(swap.frozenForkFromSession),
  }
}

/**
 * Determine whether a brokered request should use an isolated per-`(runId, sessionKey, personaHandle)`
 * credential instead of the shared run-wide persona session.
 *
 * Triggers for:
 *  - any `sessionGroupRole === 'control'` request (isolated from both shared run state and probe arms),
 *  - an `upstream_login` `SessionScope` key (`upstreamLoginSessionKey`) on any non-cleanup role, or
 *  - an explicit distinct named `session` without `sessionGroupRole` (structural only: the label text is never read).
 *
 * Skips anonymous requests, explicit `authMutation` probes, `cleanup` requests, synchronized race bursts,
 * round-scoped jar handles (`roundJarSessionHandle`) and round-jar forks (`forkFromRound`, a `kovo.diff` control /
 * probe page): those isolate only the jar, never the upstream login. An
 * `authMutation` probe thus rides the shared persona session, which the session shield keeps closed to every
 * session-destructive route (`sessionGuardOutcome`: a mutated credential is never a shield opt-in).
 */
export function resolveIsolatedSessionKey(
  req: {
    sessionGroupRole?: string
    session?: string
    forkFromRound?: string
    assignmentId?: string
    authMutation?: unknown
  },
  options: { raceBurst?: boolean; personaHandle?: string } = {},
): string | null {
  if (!options.personaHandle || req.authMutation || options.raceBurst) return null
  if (req.forkFromRound !== undefined) return null
  const assignment = isolatedKeyAssignment(
    typeof req.assignmentId === 'string' && req.assignmentId.trim() ? req.assignmentId.trim() : 'default',
  )
  const rawSession = typeof req.session === 'string' ? req.session.trim() : ''
  if (req.sessionGroupRole === 'control') {
    return `control:${assignment}:${rawSession || 'default'}`
  }
  const scope = sessionScopeOf(rawSession)
  const named = scope === null && req.sessionGroupRole === undefined
  if (req.sessionGroupRole !== 'cleanup' && (scope?.kind === 'upstream_login' || named)) {
    return `session:${assignment}:${rawSession}`
  }
  return null
}

/**
 * The assignment component of an isolated session key, percent-encoded so it never holds the `:` delimiter. Assignment
 * ids nest (a swarm worker's `${sessionAssignmentId}::w:${workerId}` extends its run session's id), so a raw component
 * would let one assignment's key prefix-match a sibling's; the encoded form makes ownership an exact component match.
 */
function isolatedKeyAssignment(assignmentId: string): string {
  return encodeURIComponent(assignmentId)
}

/** Normalize an `IsolatedPersonaSession` into canonical persona headers preserving Cookie pairs. */
export function isolatedSessionToPersonaHeaders(session: IsolatedPersonaSession | null | undefined): Record<string, string> | null {
  if (!session || typeof session !== 'object') return null
  const out: Record<string, string> = {}
  let cookieKey: string | null = null
  for (const [k, v] of Object.entries(session.headers ?? {})) {
    if (typeof v !== 'string' || !v.trim()) continue
    out[k] = v
    if (k.toLowerCase() === 'cookie') cookieKey = k
  }
  const extraCookies = session.cookies ? Object.entries(session.cookies).filter(([k, v]) => Boolean(k) && typeof v === 'string' && v.length > 0) : []
  if (extraCookies.length > 0) {
    const cookieMap = new Map<string, string>()
    const existingCookie = cookieKey ? out[cookieKey] : undefined
    if (existingCookie) {
      for (const pair of existingCookie.split(';')) {
        const idx = pair.indexOf('=')
        if (idx <= 0) continue
        const name = pair.slice(0, idx).trim()
        const value = pair.slice(idx + 1).trim()
        if (name) cookieMap.set(name, value)
      }
    }
    for (const [k, v] of extraCookies) {
      if (!cookieMap.has(k)) cookieMap.set(k, v)
    }
    const serialized = [...cookieMap.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
    if (serialized) {
      if (cookieKey && cookieKey !== 'Cookie') delete out[cookieKey]
      out.Cookie = serialized
    }
  }
  return Object.keys(out).length > 0 ? out : null
}

/** Project a newly minted `MintedPersonaSession` to `{ headers, cookies? }` for `origin` without persisting. */
export function mintedSessionToIsolatedResult(
  session: MintedPersonaSession,
  allowlist: readonly string[],
  origin: string,
  headerName?: string | null,
): IsolatedPersonaSession | null {
  const frame = frameForSessionOrigin(session, allowlist, origin, headerName)
  if (!frame || Object.keys(frame.headers).length === 0) return null
  const cookies: Record<string, string> = {}
  for (const c of frame.cookies) {
    if (c.name && c.value) cookies[c.name] = c.value
  }
  const loginResponseValues = session.scrubTokens ?? []
  return {
    headers: { ...frame.headers },
    ...(Object.keys(cookies).length > 0 ? { cookies } : {}),
    ...(loginResponseValues.length > 0 ? { loginResponseValues: [...loginResponseValues] } : {}),
  }
}

/** Locate `{ storage, projectId, personaId }` for isolated minting from run registry or store fallback. */
export function resolveIsolatedPersonaTarget(
  personaHandle: string,
  runId: string | undefined,
  registered: IsolatedPersonaTarget | undefined,
  options: { storage?: Store; projectId?: string; personaId?: string },
): IsolatedPersonaTarget | null {
  if (registered) return registered
  if (!options.storage) return null
  if (options.projectId && options.personaId) {
    return { storage: options.storage, projectId: options.projectId, personaId: options.personaId }
  }
  if (!runId) return null
  try {
    const run = options.storage.run(runId)
    const found = resolveRunPersonas(options.storage, run.projectId, run.approvedPersonaIds).get(personaHandle)
    if (!found) return null
    return { storage: options.storage, projectId: run.projectId, personaId: found.id }
  } catch {
    return null
  }
}

/** Merge session-jar cookies with Persona Vault cookies, tracking provenance names cleanly for H1 & H2. */
export function mergeJarAndVaultCookieMaps<T extends { value: string }>(params: {
  jarCookieByName: ReadonlyMap<string, T>
  vaultCookies: ReadonlyMap<string, string>
  supersedes: (entry: T, vaultVal: string) => boolean
}): {
  mergedCookies: Map<string, string>
  jarCookieNames: string[]
  vaultCookieNames: string[]
} {
  const mergedCookies = new Map<string, string>()
  const jarCookieNames: string[] = []
  const vaultCookieNames: string[] = []
  for (const [name, entry] of params.jarCookieByName) {
    const vaultVal = params.vaultCookies.get(name)
    if (vaultVal === undefined || params.supersedes(entry, vaultVal)) {
      mergedCookies.set(name, entry.value)
      jarCookieNames.push(name)
    }
  }
  for (const [k, v] of params.vaultCookies) {
    const jarEntry = params.jarCookieByName.get(k)
    if (jarEntry && params.supersedes(jarEntry, v)) continue
    mergedCookies.set(k, v)
    vaultCookieNames.push(k)
  }
  return { mergedCookies, jarCookieNames, vaultCookieNames }
}

/** Apply persona headers (excluding cross-origin sensitive headers on redirect hops) and extract vault Cookie header + names. */
export function injectPersonaHeadersOntoOutbound(params: {
  includePersona: boolean
  personaHeaders: Record<string, string> | undefined
  outboundHeaders: Record<string, string>
  stripSensitiveHeaders: boolean
  crossOriginSensitiveHeaders?: ReadonlySet<string>
  setHeader: (headers: Record<string, string>, name: string, value: string) => void
}): { personaCookieRaw: string | undefined; vaultHeaderNames: string[] } {
  let personaCookieRaw: string | undefined
  const vaultHeaderNames: string[] = []
  if (params.includePersona && params.personaHeaders) {
    for (const [k, v] of Object.entries(params.personaHeaders)) {
      const lower = k.toLowerCase()
      if (lower === 'cookie') {
        personaCookieRaw = v
      } else if (!(params.stripSensitiveHeaders && params.crossOriginSensitiveHeaders?.has(lower))) {
        params.setHeader(params.outboundHeaders, k, v)
        vaultHeaderNames.push(lower)
      }
    }
  }
  return { personaCookieRaw, vaultHeaderNames }
}

/**
 * `Secure` rule of a jarred cookie: it rides only to a potentially trustworthy origin (`isTrustworthyCookieOrigin`:
 * `https:` or plain-HTTP loopback). The ONE predicate every broker jar reader (hop selection, CSRF token binding,
 * browser mirror) shares with vault replay and browser seeding, so HTTP and browser modes attach the same cookies.
 */
export function jarCookieRidesToOrigin(entry: { readonly secure: boolean }, url: URL): boolean {
  return !entry.secure || isTrustworthyCookieOrigin(url)
}

type IssuedSameSite = NonNullable<PersonaCookieRecord['issuedSameSite']>

/** A raw-`Set-Cookie`-parsed `SameSite` (`null` / unrecognized = attribute absent) as an issued attribute. */
const issuedSameSiteOf = (raw: string | null | undefined): IssuedSameSite => {
  const lower = raw?.toLowerCase()
  return lower === 'strict' ? 'Strict' : lower === 'lax' ? 'Lax' : lower === 'none' ? 'None' : 'omitted'
}

/**
 * EXP-B3A: custody-attested issued `SameSite` of the vault cookies one hop transmitted (lowercased name -> attribute),
 * or `null` when none is attested. A vault cookie is attested only when every persona bundle record holding its exact
 * transmitted value agrees on one login-observed `issuedSameSite`, the persona's run-wide re-issue record
 * (`VaultCookieReissueLedger`, every round / jar) holds no diverging re-issue of that name, and no session-jar entry
 * of that name was issued with a different attribute (a browser holds the re-issue instead). Case-folded name
 * collisions that disagree drop.
 */
export function attestVaultCookieSameSite(params: {
  vaultCookieNames: readonly string[]
  vaultCookies: ReadonlyMap<string, string>
  records: readonly PersonaCookieRecord[] | undefined
  jarCookies: Iterable<{ readonly name: string; readonly sameSite?: string | null }> | undefined
  reissued: ReadonlySet<string>
}): Readonly<Record<string, IssuedSameSite>> | null {
  const records = params.records ?? []
  if (records.length === 0 || params.vaultCookieNames.length === 0) return null
  const jarIssued = new Map<string, Set<IssuedSameSite>>()
  for (const entry of params.jarCookies ?? []) {
    const key = entry.name.toLowerCase()
    jarIssued.set(key, (jarIssued.get(key) ?? new Set()).add(issuedSameSiteOf(entry.sameSite)))
  }
  const byKey = new Map<string, IssuedSameSite | null>()
  for (const name of params.vaultCookieNames) {
    const value = params.vaultCookies.get(name)
    if (value === undefined) continue
    const issued = new Set(records.filter(r => r.name === name && r.value === value).map(r => r.issuedSameSite))
    const [only] = issued
    const key = name.toLowerCase()
    const jar = jarIssued.get(key) ?? new Set<IssuedSameSite>()
    const attested =
      issued.size === 1 && only !== undefined && !params.reissued.has(key) && [...jar].every(v => v === only)
        ? only
        : null
    byKey.set(key, byKey.has(key) && byKey.get(key) !== attested ? null : attested)
  }
  const out: Record<string, IssuedSameSite> = {}
  for (const [key, attested] of byKey) if (attested !== null) out[key] = attested
  return Object.keys(out).length > 0 ? Object.freeze(out) : null
}

/**
 * EXP-B3A: run-scoped record of persona cookie re-issues across every round and jar (round jars are clones and a
 * prove script's fact log is fresh, so neither sees an earlier round's re-issue). A persona hop's `Set-Cookie` for a
 * name the persona's login records attest marks that name re-issued for the rest of the run unless it repeats one
 * attested record exactly (same name, value and issued attribute); deletions always mark. Bounded by the personas'
 * attested bundle cookies; `disposeRun` releases a run.
 */
export class VaultCookieReissueLedger {
  private readonly byRun = new Map<string, Map<string, Set<string>>>()

  note(
    runKey: string,
    handle: string,
    records: readonly PersonaCookieRecord[] | undefined,
    issued: Iterable<{ readonly name: string; readonly value: string; readonly sameSite?: string | null }>,
  ): void {
    const attested = (records ?? []).filter(r => r.issuedSameSite !== undefined)
    if (attested.length === 0) return
    for (const cookie of issued) {
      const key = cookie.name.toLowerCase()
      const named = attested.filter(r => r.name.toLowerCase() === key)
      if (named.length === 0) continue
      const attr = issuedSameSiteOf(cookie.sameSite)
      if (cookie.value && named.some(r => r.name === cookie.name && r.value === cookie.value && r.issuedSameSite === attr))
        continue
      const run = this.byRun.get(runKey) ?? new Map<string, Set<string>>()
      this.byRun.set(runKey, run.set(handle, (run.get(handle) ?? new Set()).add(key)))
    }
  }

  reissued(runKey: string, handle: string): ReadonlySet<string> {
    return this.byRun.get(runKey)?.get(handle) ?? new Set<string>()
  }

  disposeRun(runKey: string): void {
    this.byRun.delete(runKey)
  }
}

/**
 * Filter session-jar cookies eligible for `url` under the shared host/path scope (`cookie-scope.ts`) plus the
 * secure/expiry/SameSite rules.
 */
export function selectEligibleJarCookies<
  T extends StoredCookieHostScope & {
    name: string
    expiresAt?: number
    secure: boolean
    path: string
    sameSite?: string | null
  },
>(params: {
  cookies: Iterable<T> | undefined
  url: URL
  isCrossOriginHop: boolean
  activeMethod: string
}): Map<string, T> {
  const jarCookieByName = new Map<string, T>()
  if (!params.cookies) return jarCookieByName
  const now = Date.now()
  for (const entry of params.cookies) {
    if (!storedCookieHostAdmits(entry, params.url)) continue
    if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
    if (!jarCookieRidesToOrigin(entry, params.url)) continue
    if (!cookiePathMatches(params.url.pathname, entry.path)) continue
    const sameSiteLower = entry.sameSite?.toLowerCase()
    if (params.isCrossOriginHop && sameSiteLower === 'strict') continue
    if (params.isCrossOriginHop && sameSiteLower === 'lax' && params.activeMethod !== 'GET' && params.activeMethod !== 'HEAD') continue
    jarCookieByName.set(entry.name, entry)
  }
  return jarCookieByName
}

/**
 * Bounded, run-scoped isolated persona credential cache keyed by `(runId, sessionKey, personaHandle, origin)`.
 * Single-flight deduplicates concurrent mints for the same key and clears cleanly via `disposeRun(runId)`.
 */
export class IsolatedSessionCache {
  private readonly entriesByRun = new Map<string, Map<string, StoredIsolatedSession>>()
  private readonly inFlightByRun = new Map<string, Map<string, Promise<SettledIsolatedMint>>>()
  /** Logins minted per key (survives `evictEntry`, so a re-mint is the next frozen generation); run-disposed. */
  private readonly loginsByRun = new Map<string, Map<string, number>>()
  private readonly maxPerRun: number
  private readonly maxRuns: number

  constructor(maxPerRun = DEFAULT_MAX_ISOLATED_SESSIONS_PER_RUN, maxRuns = DEFAULT_MAX_ISOLATED_SESSION_RUNS) {
    this.maxPerRun = Math.max(1, maxPerRun)
    this.maxRuns = Math.max(1, maxRuns)
  }

  private cacheKey(sessionKey: string, personaHandle: string, origin: string): string {
    return `${sessionKey}\0${personaHandle}\0${origin}`
  }

  /**
   * Cached / joined / freshly minted isolated session; `fresh` only for the caller whose call ran the mint. A mint that
   * throws settles `mint_failed` with its error class (never cached, never erased into the `unisolatable` outcome).
   */
  async getOrMint(
    input: { runId: string; sessionKey: string; personaHandle: string; origin: string },
    mint: MintIsolatedSessionHandler,
  ): Promise<IsolatedSessionMintOutcome> {
    const key = this.cacheKey(input.sessionKey, input.personaHandle, input.origin)
    const runMap = this.entriesByRun.get(input.runId)
    const hit = runMap?.get(key)
    if (hit) {
      runMap!.delete(key)
      runMap!.set(key, hit)
      return lookupOutcome({ kind: 'session', entry: hit }, false)
    }

    let runInFlight = this.inFlightByRun.get(input.runId)
    const pending = runInFlight?.get(key)
    if (pending) return lookupOutcome(await pending, false)
    if (!runInFlight) {
      runInFlight = new Map()
      this.inFlightByRun.set(input.runId, runInFlight)
    }

    let task!: Promise<SettledIsolatedMint>
    task = (async (): Promise<SettledIsolatedMint> => {
      try {
        const raw = await mint({
          runId: input.runId,
          personaHandle: input.personaHandle,
          sessionKey: input.sessionKey,
          origin: input.origin,
        })
        const headers = isolatedSessionToPersonaHeaders(raw)
        const principal = isolatedSessionPrincipal(input.personaHandle, headers)
        if (!headers || principal.kind !== 'authenticated') return { kind: 'unisolatable' }
        const sharedWith = this.principalSharingCredential(input.runId, key, principal)
        if (sharedWith !== null) {
          const reason = `isolated session of ${input.personaHandle} reuses the credential of ${sharedWith}`
          return { kind: 'mint_failed', error: `PrincipalBindingError: ${reason}` }
        }
        const logins = this.loginsByRun.get(input.runId) ?? new Map<string, number>()
        this.loginsByRun.set(input.runId, logins)
        const ordinal = logins.get(key) ?? 0
        logins.set(key, ordinal + 1)
        const { personaHandle } = input, loginObserved = raw?.loginResponseValues ?? []
        const generation = mintSessionGeneration({ ordinal, personaHandle, mintedAt: Date.now(), headers, loginObserved })
        const entry: StoredIsolatedSession = { headers, mintedAt: generation.mintedAt, principal, generation }
        // Guard against race with `disposeRun` while mint was in flight.
        if (this.inFlightByRun.get(input.runId)?.get(key) === task) {
          this.storeEntry(input.runId, key, entry)
          getPrincipalCustodyStore(input.runId)?.registerIsolatedSession({
            sessionKey: input.sessionKey,
            personaHandle: input.personaHandle,
            origin: input.origin,
            headers: entry.headers,
            mintedAt: entry.mintedAt,
          })
        }
        return { kind: 'session', entry }
      } catch (error) {
        return { kind: 'mint_failed', error: mintErrorClass(error) }
      } finally {
        const cur = this.inFlightByRun.get(input.runId)
        if (cur?.get(key) === task) {
          cur.delete(key)
          if (cur.size === 0) this.inFlightByRun.delete(input.runId)
        }
      }
    })()

    runInFlight.set(key, task)
    return lookupOutcome(await task, true)
  }

  /**
   * Persona handle of another cached isolated session of the run whose principal is `undecidable` against `principal`
   * (a different persona label behind the SAME wire credential digest), or `null`: one login never isolates two personas.
   */
  private principalSharingCredential(runId: string, key: string, principal: PrincipalBinding): string | null {
    for (const [otherKey, other] of this.entriesByRun.get(runId) ?? []) {
      if (otherKey === key || samePrincipal(other.principal, principal) !== 'undecidable') continue
      return other.principal.principalId
    }
    return null
  }

  private storeEntry(runId: string, key: string, entry: StoredIsolatedSession): void {
    let runMap = this.entriesByRun.get(runId)
    if (!runMap) {
      if (this.entriesByRun.size >= this.maxRuns) {
        const oldestRun = this.entriesByRun.keys().next().value
        if (oldestRun !== undefined) this.entriesByRun.delete(oldestRun)
        if (oldestRun !== undefined) this.loginsByRun.delete(oldestRun)
      }
      runMap = new Map()
      this.entriesByRun.set(runId, runMap)
    }
    if (runMap.has(key)) {
      runMap.delete(key)
    } else if (runMap.size >= this.maxPerRun) {
      const oldestKey = runMap.keys().next().value
      if (oldestKey !== undefined) runMap.delete(oldestKey)
    }
    runMap.set(key, entry)
  }

  evictEntry(runId: string, sessionKey: string, personaHandle: string, origin: string): void {
    const key = this.cacheKey(sessionKey, personaHandle, origin)
    const runMap = this.entriesByRun.get(runId)
    if (runMap) {
      runMap.delete(key)
      if (runMap.size === 0) this.entriesByRun.delete(runId)
    }
    const runInFlight = this.inFlightByRun.get(runId)
    if (runInFlight) {
      runInFlight.delete(key)
      if (runInFlight.size === 0) this.inFlightByRun.delete(runId)
    }
  }

  evictPersona(runId: string, personaHandle: string): void {
    const needle = `\0${personaHandle}\0`
    for (const byRun of [this.entriesByRun, this.inFlightByRun] as Map<string, Map<string, unknown>>[]) {
      const runMap = byRun.get(runId)
      if (!runMap) continue
      for (const k of [...runMap.keys()]) if (k.includes(needle)) runMap.delete(k)
      if (runMap.size === 0) byRun.delete(runId)
    }
  }

  disposeRun(runId: string): void {
    this.entriesByRun.delete(runId)
    this.inFlightByRun.delete(runId)
    this.loginsByRun.delete(runId)
  }

  /** Every cached isolated login generation's own + login-observed values in `runId`: run host custody (C104a E4). */
  generationCustody(runId: string): NamedSecret[] {
    return [...(this.entriesByRun.get(runId)?.values() ?? [])].flatMap(({ generation: g }) => [...g.ownSecrets, ...g.loginObserved])
  }

  countForRun(runId: string): number {
    return this.entriesByRun.get(runId)?.size ?? 0
  }
}

/**
 * Principal a minted isolated session binds: the persona handle plus the minted wire credential plane (`present` with
 * the SHA-256 digest of its canonical header lines when the login produced usable persona headers, else `absent`).
 */
function isolatedSessionPrincipal(personaHandle: string, headers: Record<string, string> | null): PrincipalBinding {
  if (!headers) return classifyPrincipalBinding({ handle: personaHandle, credential: { kind: 'absent' } })
  const lines = Object.entries(headers).map(([k, v]) => `${k.toLowerCase()}:${v}`)
  const fingerprint = createHash('sha256').update(lines.sort().join('\n')).digest('hex')
  return classifyPrincipalBinding({ handle: personaHandle, credential: { kind: 'present', fingerprint } })
}

/** Persona headers one exchange carries: the shared session, or its own isolated session when one was requested. */
export interface ResolvedBrokerPersonaHeaders {
  readonly kind: 'resolved'
  readonly personaHeaders: Record<string, string> | undefined
  readonly isolatedKey: string | null
  readonly isolatedMintedAt: number
  readonly isolatedFreshMint: IsolatedFreshMint | null
}

/**
 * Persona-header resolution of one exchange. `isolated_mint_failed`: an isolated (control / fresh / named) session was
 * requested and its login threw, so the exchange has no clean credential; the shared session is never substituted.
 */
export type EffectiveBrokerPersonaHeaders =
  | ResolvedBrokerPersonaHeaders
  | {
      readonly kind: 'isolated_mint_failed'
      readonly isolatedKey: string
      readonly personaHandle: string
      readonly error: string
    }

export async function resolveEffectiveBrokerPersonaHeaders(params: {
  req: {
    sessionGroupRole?: string
    session?: string
    forkFromRound?: string
    assignmentId?: string
    authMutation?: unknown
  }
  runId: string
  initialOrigin: string
  personaHandle: string | undefined
  fallbackHeaders: Record<string, string> | undefined
  refreshedHeaders: Record<string, string> | undefined
  extraSecrets: NamedSecret[]
  isolatedSessions: IsolatedSessionCache
  mintIsolatedSession?: MintIsolatedSessionHandler
  raceBurst?: boolean
}): Promise<EffectiveBrokerPersonaHeaders> {
  const { req, runId, initialOrigin, personaHandle, fallbackHeaders, refreshedHeaders, extraSecrets, isolatedSessions, mintIsolatedSession, raceBurst } = params
  const isolatedKey = resolveIsolatedSessionKey(req, {
    ...(raceBurst !== undefined ? { raceBurst } : {}),
    ...(personaHandle !== undefined ? { personaHandle } : {}),
  })
  if (refreshedHeaders) {
    const mintedAt = isolatedKey ? Date.now() : 0
    if (isolatedKey && personaHandle) {
      extraSecrets.push(...sessionOwnSecrets(`isolated:${personaHandle}`, refreshedHeaders))
      getPrincipalCustodyStore(runId)?.registerIsolatedSession({
        sessionKey: isolatedKey,
        personaHandle,
        origin: initialOrigin,
        headers: refreshedHeaders,
        mintedAt,
      })
    }
    return { kind: 'resolved', personaHeaders: refreshedHeaders, isolatedKey, isolatedMintedAt: mintedAt, isolatedFreshMint: null }
  }
  const shared: ResolvedBrokerPersonaHeaders = {
    ...{ kind: 'resolved', personaHeaders: fallbackHeaders },
    ...{ isolatedKey: null, isolatedMintedAt: 0, isolatedFreshMint: null },
  }
  if (!isolatedKey || !personaHandle || !mintIsolatedSession) return shared
  const startedAt = Date.now()
  const mintKey = { runId, sessionKey: isolatedKey, personaHandle, origin: initialOrigin }
  const outcome = await isolatedSessions.getOrMint(mintKey, mintIsolatedSession)
  switch (outcome.kind) {
    case 'unisolatable':
      return shared
    case 'mint_failed':
      return { kind: 'isolated_mint_failed', isolatedKey, personaHandle, error: outcome.error }
    case 'session': {
      const { lookup } = outcome
      extraSecrets.push(...lookup.generation.ownSecrets)
      const isolatedFreshMint = lookup.fresh ? { origin: initialOrigin, startedAt, headers: lookup.headers } : null
      return { kind: 'resolved', personaHeaders: lookup.headers, isolatedKey, isolatedMintedAt: lookup.mintedAt, isolatedFreshMint }
    }
    default:
      return assertNeverMintOutcome(outcome)
  }
}

function assertNeverMintOutcome(outcome: never): never {
  throw new Error(`unhandled isolated-session mint outcome: ${JSON.stringify(outcome)}`)
}

/** Wall-clock ceiling of one broker-triggered persona re-auth (browser re-login included), beside the caller signal. */
export const BROKER_REAUTH_DEADLINE_MS = 15_000

/** C92 `persona_login` generation login (isolated-session mint): minted headers stay host custody; else fail closed. */
export type RoundPersonaLoginOutcome =
  | { readonly kind: 'minted'; readonly headers: Readonly<Record<string, string>> }
  | { readonly kind: 'mint_unbound' } | { readonly kind: 'unisolatable' } | { readonly kind: 'mint_failed'; readonly error: string }

export async function mintRoundPersonaLogin(
  cache: IsolatedSessionCache,
  mint: MintIsolatedSessionHandler | undefined,
  input: { runId: string; sessionKey: string; personaHandle: string; origin: string },
): Promise<RoundPersonaLoginOutcome> {
  if (mint === undefined) return { kind: 'mint_unbound' }
  const outcome = await cache.getOrMint(input, mint)
  if (outcome.kind !== 'session') return outcome
  const principal = isolatedSessionPrincipal(input.personaHandle, outcome.lookup.headers)
  if (principal.kind !== 'authenticated') return { kind: 'unisolatable' }
  return { kind: 'minted', headers: outcome.lookup.headers }
}
