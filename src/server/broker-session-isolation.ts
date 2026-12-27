import { toCanonicalOrigin } from './core/ports/floor-and-load.ts'
import { createHash } from 'node:crypto'
import { frameForSessionOrigin } from './boundary/custody/vault.ts'
import type { MintedPersonaSession } from './boundary/custody/vault.ts'
import { getPrincipalCustodyStore } from './boundary/custody/principal.ts'
import { cookieHeaderPairs, type VaultCookieScope } from './boundary/transport/broker-hop-cookies.ts'
import type { NamedSecret } from './redact.ts'
import { assertNever } from '../shared/run-status.ts'
import { onSiblingClones, type ForkLoginLatches, type SessionIntent } from './boundary/auth/fork-session-contracts.ts'
import type { IsolatedMintResult, UnisolatableReason } from './boundary/auth/isolated-mint-target.ts'
import type { S0SessionVault } from './boundary/auth/s0-session-vault.ts'
import type { RuntimeHopRound } from './core/ports/kovo-scan-runtime-http.ts'
import type { RuntimeForkDial } from './core/ports/kovo-scan-runtime-http.ts'
import { classifyPrincipalBinding, samePrincipal, sessionScopeKey, sessionScopeOf } from './core/auth/principal-binding.ts'
import type { PrincipalBinding } from './core/auth/principal-binding.ts'
import {
  mintSessionGeneration,
  type SessionGeneration,
  sessionOwnSecrets,
} from './boundary/transport/broker-session-generations.ts'

export {
  jarCookieRidesToOrigin,
  mergeJarAndVaultCookieMaps,
  selectEligibleJarCookies,
} from './boundary/transport/broker-hop-cookies.ts'

export interface IsolatedPersonaSession {
  headers: Record<string, string>
  cookies?: Record<string, string>
  /** Path scope of every cookie in `headers` the login knows it for (absent: a flat credential riding every path). */
  cookieScopes?: readonly VaultCookieScope[]
  /** Credential values the login's own response produced beyond `headers` (`MintedPersonaSession.scrubTokens`). */
  loginResponseValues?: readonly string[]
}

/** Which copy of the target a login signs in to: the live one, or the ONE lab fork its hop dials (never both). */
export type LoginUniverse =
  | { readonly kind: 'canonical' }
  | { readonly kind: 'fork'; readonly dial: RuntimeForkDial }

export const CANONICAL_LOGIN: LoginUniverse = Object.freeze({ kind: 'canonical' })

export interface MintIsolatedSessionInput {
  runId: string
  personaHandle: string
  sessionKey: string
  origin?: string
  readonly universe: LoginUniverse
}

export type MintIsolatedSessionHandler = (
  input: MintIsolatedSessionInput,
) => Promise<IsolatedMintResult>

export interface CachedIsolatedSession {
  headers: Record<string, string>
  /** Epoch ms of the login, strictly increasing per isolated key + origin: a later login always compares newer. */
  mintedAt: number
  readonly cookieScopes: readonly VaultCookieScope[]
}

/** The isolated login a rejected exchange rode, judged by {@link IsolatedSessionCache.remint}. */
export interface ServedIsolatedLogin {
  readonly mintedAt: number
  /** When a sibling exchange's response ended the session (`null` = not known dead): no older login is reusable. */
  readonly deadSince: number | null
}

/** One keyed login as the cache runs it: a {@link MintIsolatedSessionHandler} bound to its universe (`loginIn`). */
interface IsolatedLogin {
  readonly universe: LoginUniverse
  readonly run: (key: IsolatedMintKey) => Promise<IsolatedMintResult>
}

export const loginIn = (mint: MintIsolatedSessionHandler, universe: LoginUniverse): IsolatedLogin => ({
  universe,
  run: key => mint({ ...key, universe }),
})

interface IsolatedMintKey {
  readonly runId: string
  readonly sessionKey: string
  readonly personaHandle: string
  readonly origin: string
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
 * isolate (no login to replay, `why`: the shared session stays authoritative), or a login that THREW, faulted or
 * yielded no usable credential (`mint_failed`, with its error class): never confused with the shared session.
 */
export type IsolatedSessionMintOutcome =
  | { readonly kind: 'session'; readonly lookup: IsolatedSessionLookup }
  | { readonly kind: 'unisolatable'; readonly why: UnisolatableReason }
  | { readonly kind: 'mint_failed'; readonly error: string }

/** A cached isolated session plus the principal its minted wire credential binds (never leaves the cache). */
type StoredIsolatedSession = CachedIsolatedSession & {
  readonly principal: Extract<PrincipalBinding, { readonly kind: 'authenticated' }>
  readonly generation: SessionGeneration
  /** The copy of the target it signed in to. */
  readonly universe: LoginUniverse
}

/** Settled single-flight mint (cached on `session` only). */
type SettledIsolatedMint =
  | { readonly kind: 'session'; readonly entry: StoredIsolatedSession }
  | { readonly kind: 'unisolatable'; readonly why: UnisolatableReason }
  | { readonly kind: 'mint_failed'; readonly error: string }

function mintErrorClass(error: unknown): string {
  if (error instanceof Error) return `${error.name}: ${error.message}`
  return String(error)
}

function lookupOutcome(settled: SettledIsolatedMint, fresh: boolean): IsolatedSessionMintOutcome {
  if (settled.kind !== 'session') return settled
  const { entry } = settled
  return { kind: 'session', lookup: { ...entry, headers: { ...entry.headers }, fresh } }
}

/** A login this resolution minted for an isolated session: drives the one-GET `SessionConcurrencyMode` probe. */
export interface IsolatedFreshMint {
  readonly origin: string
  readonly startedAt: number
  readonly headers: Record<string, string>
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
 * no warm-up hop ever rode it, so none of the cookies that warm-up collected ride the control), `closure` (a
 * credential-free redirect closure: only the cookies its `Location` hop sets) and `absent` (one absent-object control:
 * released right after its send, so the next one starts with no cookie at all).
 */
export type RoundEphemeralJarClass = 'control' | 'unarmed' | 'closure' | 'absent'

export const ROUND_EPHEMERAL_JAR_CLASSES: readonly RoundEphemeralJarClass[] = ['control', 'unarmed', 'closure', 'absent']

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

/** The broker's `roundId` of a hop's host-stamped round: the handle its round end releases (`null`: no round sent it). */
export function brokerRoundIdOf(round: RuntimeHopRound): string | null {
  switch (round.kind) {
    case 'round':
      return roundSessionBrokerHandle(round.session)
    case 'no_round':
      return null
    default:
      return assertNever(round, 'RuntimeHopRound')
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
 * The session key of one persona login inside lab fork `forkId`: `ownKey`'s isolated session, or the fork's copy of the
 * shared one (`null`). No live session key starts with `fork:`, so a fork login never resolves for a live hop.
 */
export function forkSessionKey(forkId: string, ownKey: string | null): string {
  return `fork:${encodeURIComponent(forkId)}:${ownKey ?? 'shared'}`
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
  const out = new Map<string, string>()
  let cookieKey: string | null = null
  for (const [k, v] of Object.entries(session.headers ?? {})) {
    if (typeof v !== 'string' || !v.trim()) continue
    out.set(k, v)
    if (k.toLowerCase() === 'cookie') cookieKey = k
  }
  // The header stays verbatim (a name repeated at several paths included, most specific first); only absent names join.
  const headerCookie = cookieKey === null ? '' : (out.get(cookieKey) ?? '')
  const held = new Set(cookieHeaderPairs(headerCookie).map(([name]) => name))
  const extra = Object.entries(session.cookies ?? {}).filter(([k, v]) => k && typeof v === 'string' && v.length > 0 && !held.has(k))
  if (extra.length > 0) {
    if (cookieKey !== null) out.delete(cookieKey)
    out.set('Cookie', [...(headerCookie ? [headerCookie] : []), ...extra.map(([k, v]) => `${k}=${v}`)].join('; '))
  }
  return out.size > 0 ? Object.fromEntries(out) : null
}

/** Project a newly minted `MintedPersonaSession` to `{ headers, cookies? }` for `origin` without persisting. */
export function mintedSessionToIsolatedResult(
  session: MintedPersonaSession,
  allowlist: readonly string[],
  origin: string,
  headerName?: string | null,
): IsolatedPersonaSession | null {
  const target = toCanonicalOrigin(origin)
  const frame = target && frameForSessionOrigin(session, allowlist, target, headerName)
  if (!frame || Object.keys(frame.headers).length === 0) return null
  const cookies = new Map<string, string>()
  // Most specific path first: the first record of a name is the one a server reads.
  for (const c of frame.cookies) {
    if (c.name && c.value && !cookies.has(c.name)) cookies.set(c.name, c.value)
  }
  const cookieScopes = frame.cookies.map(({ name, value, path }) => ({ name, value, path }))
  const loginResponseValues = session.scrubTokens ?? []
  return {
    headers: { ...frame.headers },
    ...(cookies.size > 0 ? { cookies: Object.fromEntries(cookies), cookieScopes } : {}),
    ...(loginResponseValues.length > 0 ? { loginResponseValues: [...loginResponseValues] } : {}),
  }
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
 * Bounded, run-scoped isolated persona credential cache keyed by `(runId, sessionKey, personaHandle, origin)`.
 * Single-flight deduplicates concurrent mints for the same key and clears cleanly via `disposeRun(runId)`.
 */
export class IsolatedSessionCache {
  private readonly entriesByRun = new Map<string, Map<string, StoredIsolatedSession>>()
  private readonly inFlightByRun = new Map<string, Map<string, Promise<SettledIsolatedMint>>>()
  /** Logins minted per key + the latest one's `mintedAt` (survives `evictEntry`: a re-mint is the next generation). */
  private readonly loginsByRun = new Map<string, Map<string, { readonly count: number; readonly mintedAt: number }>>()
  private readonly maxPerRun: number
  private readonly maxRuns: number

  /** Told once per login whose credential equals a sibling clone's. */
  private readonly onSiblingCollision: (runId: string) => void

  constructor(
    onSiblingCollision: (runId: string) => void = () => {},
    maxPerRun = DEFAULT_MAX_ISOLATED_SESSIONS_PER_RUN,
    maxRuns = DEFAULT_MAX_ISOLATED_SESSION_RUNS,
  ) {
    this.onSiblingCollision = onSiblingCollision
    this.maxPerRun = Math.max(1, maxPerRun)
    this.maxRuns = Math.max(1, maxRuns)
  }

  private cacheKey(sessionKey: string, personaHandle: string, origin: string): string {
    return `${sessionKey}\0${personaHandle}\0${origin}`
  }

  /**
   * Cached / joined / freshly minted isolated session; `fresh` only for the caller whose call ran the mint. A mint that
   * throws or faults settles `mint_failed` with its error class (never cached, never erased into `unisolatable`).
   */
  async getOrMint(
    input: IsolatedMintKey,
    mint: IsolatedLogin,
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
        const minted: IsolatedMintResult = await mint.run({
          runId: input.runId,
          personaHandle: input.personaHandle,
          sessionKey: input.sessionKey,
          origin: input.origin,
        })
        switch (minted.kind) {
          case 'unisolatable':
            return { kind: 'unisolatable', why: minted.why }
          case 'fault':
            return { kind: 'mint_failed', error: `IsolatedMintFault: ${minted.why}: ${minted.detail}` }
          case 'minted':
            break
          default:
            return assertNever(minted, 'IsolatedMintResult')
        }
        const raw = minted.session
        const headers = isolatedSessionToPersonaHeaders(raw)
        const principal = isolatedSessionPrincipal(input.personaHandle, headers)
        if (!headers || principal.kind !== 'authenticated') {
          const reason = `isolated login of ${input.personaHandle} yielded no authenticated principal`
          return { kind: 'mint_failed', error: `PrincipalBindingError: ${reason}` }
        }
        const sharedWith = this.principalSharingCredential(input.runId, key, principal, mint.universe)
        if (sharedWith !== null) {
          const reason = `isolated session of ${input.personaHandle} reuses the credential of ${sharedWith}`
          return { kind: 'mint_failed', error: `PrincipalBindingError: ${reason}` }
        }
        const logins = this.loginsByRun.get(input.runId) ?? new Map<string, { count: number; mintedAt: number }>()
        this.loginsByRun.set(input.runId, logins)
        const prior = logins.get(key) ?? { count: 0, mintedAt: 0 }
        const ordinal = prior.count, mintedAt = Math.max(Date.now(), prior.mintedAt + 1)
        logins.set(key, { count: ordinal + 1, mintedAt })
        const { personaHandle } = input, { loginResponseValues: loginObserved = [], cookieScopes = [] } = raw
        const generation = mintSessionGeneration({ ordinal, personaHandle, mintedAt, headers, loginObserved })
        const entry: StoredIsolatedSession = { headers, mintedAt, cookieScopes, principal, generation, universe: mint.universe }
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
   * Replace the login a rejected exchange rode. A late rejection of a login already replaced reuses the newer cached one
   * (evicting it would log in again and end a healthy session on a single-session app); otherwise the served login is
   * evicted and minted anew. A mint in flight is joined: it began after the served login left the cache.
   */
  async remint(input: IsolatedMintKey, served: ServedIsolatedLogin, mint: IsolatedLogin): Promise<IsolatedSessionMintOutcome> {
    const cached = this.entriesByRun.get(input.runId)?.get(this.cacheKey(input.sessionKey, input.personaHandle, input.origin))
    const reusable = cached !== undefined && cached.mintedAt > Math.max(served.mintedAt, served.deadSince ?? 0)
    if (cached !== undefined && !reusable) this.evictEntry(input.runId, input.sessionKey, input.personaHandle, input.origin)
    return this.getOrMint(input, mint)
  }

  /** The cached login of `input`, without minting one (`null`: none). */
  cached(input: IsolatedMintKey): IsolatedSessionLookup | null {
    const entry = this.entriesByRun.get(input.runId)?.get(this.cacheKey(input.sessionKey, input.personaHandle, input.origin))
    return entry === undefined ? null : { ...entry, headers: { ...entry.headers }, fresh: false }
  }

  /** The cached login whose credential is exactly `headers` (`null`: none, e.g. evicted or another origin's). */
  loginOf(input: IsolatedMintKey, headers: Record<string, string>): CachedIsolatedSession | null {
    const cached = this.entriesByRun.get(input.runId)?.get(this.cacheKey(input.sessionKey, input.personaHandle, input.origin))
    if (cached === undefined || Object.keys(headers).length !== Object.keys(cached.headers).length) return null
    return Object.entries(cached.headers).every(([k, v]) => headers[k] === v) ? cached : null
  }

  /**
   * Persona handle of another cached isolated session of the run whose principal is `undecidable` against `principal`
   * (a different persona label behind the SAME wire credential digest), or `null`: one login never isolates two personas.
   * Exempt: an equal credential drawn on another clone of the login's own VM template ({@link onSiblingClones}).
   */
  private principalSharingCredential(runId: string, key: string, principal: PrincipalBinding, universe: LoginUniverse): string | null {
    let exempted = false
    for (const [otherKey, other] of this.entriesByRun.get(runId) ?? []) {
      if (otherKey === key || samePrincipal(other.principal, principal) !== 'undecidable') continue
      const on = other.universe
      if (universe.kind !== 'fork' || on.kind !== 'fork' || !onSiblingClones(universe.dial, on.dial)) return other.principal.principalId
      exempted = true
    }
    if (exempted) this.onSiblingCollision(runId)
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
  /** Where a fork hop's credential comes from; a live hop always rides a `live` one. */
  readonly credentialSource: 'live' | 's0_immutable_vault' | 'fork_local_login'
  readonly isolatedKey: string | null
  /**
   * The session an expiry of this exchange re-logs in: `isolatedKey`, except that a fork hop still riding the shared
   * credential (the fork cloned its session) recovers its own fork session (`forkSessionKey`). `null`: the live shared one.
   */
  readonly recoveryKey: string | null
  readonly isolatedMintedAt: number
  /** Path scopes of the isolated login's cookies (`[]`: the shared session, whose bundle holds them, or none known). */
  readonly isolatedCookieScopes: readonly VaultCookieScope[]
  readonly isolatedFreshMint: IsolatedFreshMint | null
}

/**
 * Persona-header resolution of one exchange. `isolated_mint_failed`: an isolated (control / fresh / named) session was
 * requested and its login threw or cannot exist (an imported session), so the exchange has no clean credential; the
 * shared session is never substituted.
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
  req: SessionIntent & {
    sessionGroupRole?: string
    session?: string
    forkFromRound?: string
    assignmentId?: string
    forkDial?: RuntimeForkDial
  }
  runId: string
  initialOrigin: string
  personaHandle: string | undefined
  fallbackHeaders: Record<string, string> | undefined
  refreshedHeaders: Record<string, string> | undefined
  extraSecrets: NamedSecret[]
  /** The logins of the exchange's own universe (a fork hop never reads or writes the live run's). */
  isolatedSessions: IsolatedSessionCache
  /** What this run's forks taught about the sessions their clones lose. */
  forkLogins: ForkLoginLatches
  /** The run's credentials as they stood before its first hop. */
  s0Vault: S0SessionVault
  mintIsolatedSession?: MintIsolatedSessionHandler
  raceBurst?: boolean
}): Promise<EffectiveBrokerPersonaHeaders> {
  const { req, runId, initialOrigin, personaHandle, fallbackHeaders, refreshedHeaders, extraSecrets, isolatedSessions, mintIsolatedSession, raceBurst } = params
  const ownKey = resolveIsolatedSessionKey(req, {
    ...(raceBurst !== undefined ? { raceBurst } : {}),
    ...(personaHandle !== undefined ? { personaHandle } : {}),
  })
  const forkKey = req.forkDial !== undefined && personaHandle ? forkSessionKey(req.forkDial.forkId, ownKey) : null
  const universe: LoginUniverse = req.forkDial === undefined ? CANONICAL_LOGIN : { kind: 'fork', dial: req.forkDial }
  const isolatedKey = forkKey ?? ownKey
  const loginSource = universe.kind === 'fork' ? 'fork_local_login' : 'live'
  if (refreshedHeaders) {
    // A retry rides the login its re-mint cached: it keeps that login's own time, so later hops see one credential.
    const login = isolatedKey && personaHandle
      ? isolatedSessions.loginOf({ runId, sessionKey: isolatedKey, personaHandle, origin: initialOrigin }, refreshedHeaders)
      : null
    const mintedAt = isolatedKey ? (login?.mintedAt ?? Date.now()) : 0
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
    return {
      ...{ kind: 'resolved', personaHeaders: refreshedHeaders, isolatedKey, recoveryKey: isolatedKey, isolatedMintedAt: mintedAt },
      ...{ isolatedCookieScopes: login?.cookieScopes ?? [], isolatedFreshMint: null },
      credentialSource: login === null ? 'live' : loginSource,
    }
  }
  // A fork hop rides the pre-run credential itself, never the live copy of it a later re-login may replace.
  const vaultKey = req.forkDial && personaHandle ? { runId, personaHandle, origin: initialOrigin } : null
  const frozen = vaultKey && params.s0Vault.frozenCopyOf(vaultKey, fallbackHeaders)
  const shared: ResolvedBrokerPersonaHeaders = {
    ...{ kind: 'resolved', personaHeaders: frozen ?? fallbackHeaders, credentialSource: frozen ? 's0_immutable_vault' : 'live' },
    ...{ isolatedKey: null, recoveryKey: forkKey, isolatedMintedAt: 0, isolatedCookieScopes: [], isolatedFreshMint: null },
  }
  if (!isolatedKey || !personaHandle || !mintIsolatedSession) return shared
  const startedAt = Date.now()
  const mintKey = { runId, sessionKey: isolatedKey, personaHandle, origin: initialOrigin }
  // A fork hop of the shared session rides the clone's copy of it until its own expiry minted the fork a login, or a
  // sibling fork of its `S_0` proved that the clones hold no copy. An auth mutation keeps the credential it mutated.
  const held = ownKey === null ? isolatedSessions.cached(mintKey) : null
  const latchKey = { runId, s0Epoch: req.forkDial?.s0Epoch ?? null, personaHandle }
  const latched = ownKey === null && held === null && params.forkLogins.requiresLogin(latchKey, req)
  const leftVault = ownKey === null && held === null && frozen === null && vaultKey !== null && req.forkDial !== undefined &&
    params.s0Vault.requiresForkLogin(vaultKey, req.forkDial, req) ? { key: vaultKey, dial: req.forkDial } : null
  if (ownKey === null && ((held === null && !latched && leftVault === null) || req.authMutation)) return shared
  const outcome: IsolatedSessionMintOutcome =
    held === null
      ? await isolatedSessions.getOrMint(mintKey, loginIn(mintIsolatedSession, universe))
      : { kind: 'session', lookup: held }
  switch (outcome.kind) {
    case 'unisolatable':
      if (leftVault) params.s0Vault.noteFailedLogin(leftVault.key, leftVault.dial, outcome.kind)
      // A session that asked for its own live login may end it: an imported one is the only session the persona has.
      if (outcome.why === 'imported_session' && universe.kind === 'canonical' && req.sessionGroupRole !== 'control') {
        const error = 'imported_session: an imported credential has no login of its own, and its one session is shared'
        return { kind: 'isolated_mint_failed', isolatedKey, personaHandle, error }
      }
      return shared
    case 'mint_failed':
      if (leftVault) params.s0Vault.noteFailedLogin(leftVault.key, leftVault.dial, outcome.error)
      if (latched) params.forkLogins.releaseFailed(latchKey, outcome.error)
      if (latched || leftVault) return shared
      return { kind: 'isolated_mint_failed', isolatedKey, personaHandle, error: outcome.error }
    case 'session': {
      const { lookup } = outcome
      extraSecrets.push(...lookup.generation.ownSecrets)
      // Only a live login can evict the live shared session: a fork's own login is never probed for it.
      const evicts = lookup.fresh && universe.kind === 'canonical'
      const isolatedFreshMint = evicts ? { origin: initialOrigin, startedAt, headers: lookup.headers } : null
      return {
        ...{ kind: 'resolved', personaHeaders: lookup.headers, isolatedKey, recoveryKey: isolatedKey, isolatedMintedAt: lookup.mintedAt },
        ...{ isolatedCookieScopes: lookup.cookieScopes, isolatedFreshMint, credentialSource: loginSource },
      }
    }
    default:
      return assertNeverMintOutcome(outcome)
  }
}

function assertNeverMintOutcome(outcome: never): never {
  throw new Error(`unhandled isolated-session mint outcome: ${JSON.stringify(outcome)}`)
}

/** How long one exchange waits for a broker-triggered persona re-auth: it detaches the caller, never the re-login. */
export const BROKER_REAUTH_DEADLINE_MS = 15_000

/** C92 `persona_login` generation login (isolated-session mint): minted headers stay host custody; else fail closed. */
export type RoundPersonaLoginOutcome =
  | { readonly kind: 'minted'; readonly headers: Readonly<Record<string, string>> }
  | { readonly kind: 'mint_unbound' } | { readonly kind: 'unisolatable' } | { readonly kind: 'mint_failed'; readonly error: string }

export async function mintRoundPersonaLogin(
  cache: IsolatedSessionCache,
  mint: MintIsolatedSessionHandler | undefined,
  universe: LoginUniverse,
  input: { runId: string; sessionKey: string; personaHandle: string; origin: string },
): Promise<RoundPersonaLoginOutcome> {
  if (mint === undefined) return { kind: 'mint_unbound' }
  const outcome = await cache.getOrMint(input, loginIn(mint, universe))
  if (outcome.kind !== 'session') return outcome
  return { kind: 'minted', headers: outcome.lookup.headers }
}
