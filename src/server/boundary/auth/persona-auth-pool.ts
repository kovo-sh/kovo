/**
 * Persona session pool: the per-worker session clone pool with coordinated single-flight refresh.
 *
 * v6 replaces the v5 60 s per-persona global lockout with generation-based coordination:
 * - an entry has at most one renewal in progress; concurrent callers await it, each detaching on its own signal. A
 *   detached caller never cancels the renewal (only its run does), so a rotated credential always reaches the entry;
 * - a caller that saw an older generation is told "already fresh" and retries immediately; a rejection of the current
 *   generation inside the pacing window is `paced`, never a success;
 * - every login that replaces another (sign-in, resume, scope edit, renewal) is announced once to the run's rotation
 *   observers (custody + session jars);
 * - a clone logout/rotation is local to that clone and never cascades 401s to siblings;
 * - `rotate()` bumps the shared generation after an out-of-band rotation (logout probe,
 *   token swap) so sibling workers retry with the fresh credential instead of re-authenticating.
 */

import { assertNever } from '../../../shared/run-status.ts'
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  CredentialGeneration,
  PersonaPoolRotation,
  RenewalError,
  PersonaSessionClone,
  PersonaSessionPoolOptions,
  PersonaSessionRefreshOptions,
  PersonaSessionRefreshOutcome,
  PersonaSessionRegistration,
  RefreshTrigger,
} from './persona-auth-types.ts'
import {
  asksForRequest,
  credentialGeneration,
  UNATTRIBUTED_GENERATION,
} from './persona-auth-types.ts'
import type { SignInFailure } from './sign-in-failure.ts'
import { isErr } from '../../core/fx/result.ts'
import { untilSettledOrDetached } from '../../core/async/ref-counted-flight.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { frameForSessionOrigin, isSessionExpired } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
} from '../custody/vault.ts'
import { BrowserRefreshAbortedError, isPersonaRefreshCancellation } from './refresh-abort.ts'
import { cookieCodec, promoteFlatSessionBundle } from './auth-credential-codec.ts'
import { reportCustodyFailure } from '../browser/browser-custody-failure.ts'

interface ResolvedSessionPoolPolicy {
  minRefreshIntervalMs: number
  failureBackoffBaseMs: number
  failureBackoffMaxMs: number
  circuitBreakerThreshold: number
  circuitBreakerOpenMs: number
  now: () => number
}

const DEFAULT_SESSION_POOL_POLICY: ResolvedSessionPoolPolicy = {
  minRefreshIntervalMs: 5_000,
  failureBackoffBaseMs: 2_000,
  failureBackoffMaxMs: 60_000,
  circuitBreakerThreshold: 3,
  circuitBreakerOpenMs: 60_000,
  now: () => Date.now(),
}

/** A session this close to its end is renewed before it is used. */
const EXPIRY_SKEW_MS = 5_000

const SIGN_IN = { kind: 'sign_in' } as const

export function normalizePoolRunId(runId?: string | null): string | undefined {
  if (typeof runId !== 'string') return undefined
  const trimmed = runId.trim()
  return trimmed.length > 0 ? trimmed : undefined
}

/** Canonical PersonaSessionPool key: `${runId}:${handle}` when run-scoped, else bare `handle`. */
export function personaPoolKey(handle: string, runId?: string | null): string {
  const normalized = normalizePoolRunId(runId)
  return normalized ? `${normalized}:${handle}` : handle
}

/**
 * Collision-free entries-map key. The `${runId}:${handle}` label is ambiguous (unscoped handle `run-b:alice` ===
 * run `run-b` handle `alice`), so lookups key on the structured (runId, handle) pair instead.
 */
function entrySlot(handle: string, runId: string | undefined): string {
  return JSON.stringify([runId ?? null, handle])
}

/** Asked before the clock replaces the login of `handle`; `signal`: a request waits for the renewal by now. */
type BeforePeriodicRefresh = (ev: {
  readonly handle: string
  readonly signal: AbortSignal
}) => Promise<void>

interface PersonaSessionPoolEntry {
  key: string
  runId?: string
  tenantId?: string | null
  handle: string
  session: MintedPersonaSession
  allowlist: string[]
  generation: number
  refresh?: NonNullable<PersonaSessionRegistration['refresh']>
  onRefreshError?: (why: RenewalError) => void
  /** The renewal in progress (`null` = none). */
  renewing: Promise<PersonaSessionRefreshOutcome> | null
  /** Of the last renewal: whether a request waits for it. */
  requestAsks: AbortController
  /** What the last renewal was started for. */
  renewingFor: RefreshTrigger['kind'] | null
  /** Announces a new login to the run's observers. */
  announce: (rotation: PersonaPoolRotation) => void
  /** Lets the run's observers ask about the current login before the clock replaces it. */
  beforePeriodic: (signal: AbortSignal) => Promise<void>
  refreshCount: number
  lastRefreshedAt: number
  consecutiveFailures: number
  nextRetryAt: number
  /** Until when the app lets nobody sign in, by its own answer to the last renewal. */
  throttledUntil: number
  circuitOpenUntil: number
  /** Generation minted by the last successful upstream refresh (`0` = none yet). */
  refreshedGeneration: number
  /** Latest generation with an observed authenticated success ({@link PersonaSessionPool.noteSuccess}). */
  succeededGeneration: number
  /** Refreshed generation that reported unauthorized before any success (charged once as a refresh failure). */
  unauthorizedSinceRefresh: number
  policy: ResolvedSessionPoolPolicy
  clones: Set<PersonaSessionCloneImpl>
  /** Set once unregistered: an in-flight refresh settling afterwards never commits into a torn-down entry. */
  retired: boolean
}

/** What a clone still answers. Only a serving one hands out credentials; a logout outlives a disposal, in either order. */
type ClonePhase =
  | {
      readonly phase: 'serving'
      /** Cookies set on this clone only, and the pool generation they were seen under. */
      readonly cookies: readonly PersonaCookieRecord[]
      readonly cookiesGeneration: number
    }
  | { readonly phase: 'logged-out' }
  /** Disposed (or its entry was unregistered). */
  | { readonly phase: 'disposed' }

export class PersonaSessionCloneImpl implements PersonaSessionClone {
  readonly id: string
  readonly handle: string
  readonly runId?: string
  private state: ClonePhase
  private seenGeneration: number
  private lastServedGeneration: number
  private readonly entry: PersonaSessionPoolEntry

  constructor(handle: string, entry: PersonaSessionPoolEntry, id?: string) {
    this.id = id ?? `clone-${handle}-${Math.random().toString(36).slice(2, 10)}`
    this.handle = handle
    if (entry.runId !== undefined) this.runId = entry.runId
    this.entry = entry
    this.seenGeneration = entry.generation
    this.lastServedGeneration = entry.generation
    this.state = { phase: 'serving', cookies: [], cookiesGeneration: entry.generation }
    entry.clones.add(this)
  }

  get generation(): number {
    return this.seenGeneration
  }

  get servedGeneration(): number {
    return this.lastServedGeneration
  }

  get poolGeneration(): number {
    return this.entry.generation
  }

  syncServedGeneration(): number {
    this.lastServedGeneration = this.entry.generation
    return this.lastServedGeneration
  }

  isLoggedOut(): boolean {
    return this.state.phase === 'logged-out'
  }

  /** This clone's own cookies (`null`: it serves nothing). Those from before a refresh never overwrite fresh ones. */
  private get localCookies(): readonly PersonaCookieRecord[] | null {
    if (this.state.phase !== 'serving' || this.entry.retired) return null
    return this.state.cookiesGeneration === this.entry.generation ? this.state.cookies : []
  }

  private view(cookies: readonly PersonaCookieRecord[]): MintedPersonaSession {
    this.lastServedGeneration = this.entry.generation
    if (!cookies.length) return this.entry.session
    const base = this.entry.session
    const baseBundle = promoteFlatSessionBundle(base, this.entry.allowlist, base.headerName)
    const { bundle: _flatBundle, ...rest } = base
    const bundle = cookieCodec.merge(baseBundle, cookies)
    return bundle ? { ...rest, bundle } : rest
  }

  private frameFor(rawOrigin: string): ReturnType<typeof frameForSessionOrigin> {
    const origin = toCanonicalOrigin(rawOrigin)
    const cookies = origin === null ? null : this.localCookies
    if (origin === null || cookies === null) return null
    const { allowlist, session } = this.entry
    return frameForSessionOrigin(this.view(cookies), allowlist, origin, session.headerName)
  }

  headersFor(rawOrigin: string): Record<string, string> | null {
    const frame = this.frameFor(rawOrigin)
    return frame && Object.keys(frame.headers).length ? frame.headers : null
  }

  storageFor(rawOrigin: string): PersonaStorageSnapshot | null {
    return this.frameFor(rawOrigin)?.storage ?? null
  }

  cookiesFor(rawOrigin: string): PersonaCookieRecord[] {
    return this.frameFor(rawOrigin)?.cookies ?? []
  }

  applySetCookie(origin: string, setCookieLines: readonly string[]): void {
    const own = this.localCookies
    if (own === null) return
    let parsedOrigin: URL
    try {
      parsedOrigin = new URL(origin)
    } catch {
      return
    }
    const next: PersonaCookieRecord[] = []
    for (const line of setCookieLines) {
      const cookie = cookieCodec.parseSetCookieRecord(line, parsedOrigin)
      if (cookie) next.push(cookie)
    }
    if (!next.length) return
    // One canonical jar identity (case-folded scope, host-only apart from `Domain`), the same key `merge` uses.
    const replaced = new Set(next.map(cookieCodec.jarKey))
    const kept = own.filter(existing => !replaced.has(cookieCodec.jarKey(existing)))
    this.state = {
      phase: 'serving',
      cookies: [...kept, ...next],
      cookiesGeneration: this.entry.generation,
    }
  }

  async reportUnauthorized(
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    switch (this.state.phase) {
      case 'logged-out':
        return 'logged-out'
      case 'disposed':
        return 'unknown'
      case 'serving':
        if (this.entry.retired) return 'unknown'
        break
      default:
        return assertNever(this.state)
    }
    const observed = observedGeneration ?? this.seenGeneration
    const trigger: RefreshTrigger = {
      kind: 'expiry',
      servedGeneration: credentialGeneration(observed),
    }
    const outcome = await PersonaSessionPool.refreshEntry(this.entry, trigger, options)
    if (outcome === 'refreshed' || outcome === 'already-fresh') {
      this.seenGeneration = this.entry.generation
      this.lastServedGeneration = this.entry.generation
    }
    return outcome
  }

  logout(): void {
    this.state = { phase: 'logged-out' }
    this.entry.clones.delete(this)
  }

  dispose(): void {
    if (this.state.phase !== 'logged-out') this.state = { phase: 'disposed' }
    this.entry.clones.delete(this)
  }
}

export class PersonaSessionPool {
  private readonly entries = new Map<string, PersonaSessionPoolEntry>()
  private readonly policy: ResolvedSessionPoolPolicy
  /** Rotation observers by run (`observeRotations`). */
  private readonly observers = new Map<string, Set<(rotation: PersonaPoolRotation) => void>>()

  /** Who asks about a login before the clock replaces it, by run (`observeBeforePeriodicRefresh`). */
  private readonly periodicHooks = new Map<string, Set<BeforePeriodicRefresh>>()

  constructor(options: PersonaSessionPoolOptions = {}) {
    this.policy = {
      minRefreshIntervalMs: Math.max(
        0,
        options.minRefreshIntervalMs ?? DEFAULT_SESSION_POOL_POLICY.minRefreshIntervalMs,
      ),
      failureBackoffBaseMs: Math.max(
        0,
        options.failureBackoffBaseMs ?? DEFAULT_SESSION_POOL_POLICY.failureBackoffBaseMs,
      ),
      failureBackoffMaxMs: Math.max(
        0,
        options.failureBackoffMaxMs ?? DEFAULT_SESSION_POOL_POLICY.failureBackoffMaxMs,
      ),
      circuitBreakerThreshold: Math.max(
        1,
        options.circuitBreakerThreshold ?? DEFAULT_SESSION_POOL_POLICY.circuitBreakerThreshold,
      ),
      circuitBreakerOpenMs: Math.max(
        0,
        options.circuitBreakerOpenMs ?? DEFAULT_SESSION_POOL_POLICY.circuitBreakerOpenMs,
      ),
      now: options.now ?? DEFAULT_SESSION_POOL_POLICY.now,
    }
  }

  /** Exactly the named scope's entry: a run-less lookup never resolves some run's entry. */
  private resolveEntry(handle: string, runId?: string): PersonaSessionPoolEntry | undefined {
    return this.entries.get(entrySlot(handle, normalizePoolRunId(runId)))
  }

  /** Observe every sign-in and upstream renewal committed to `runId`'s entries, synchronously; returns the unsubscribe. */
  observeRotations(
    runId: string | undefined,
    observer: (rotation: PersonaPoolRotation) => void,
  ): () => void {
    const scope = normalizePoolRunId(runId) ?? ''
    const run = this.observers.get(scope) ?? new Set()
    this.observers.set(scope, run.add(observer))
    return () => {
      run.delete(observer)
      if (run.size === 0 && this.observers.get(scope) === run) this.observers.delete(scope)
    }
  }

  /**
   * Await `hook` before every renewal of `runId`'s entries that only the clock asked for, while the old login still stands;
   * returns the unsubscribe. No other renewal waits for it: those replace a login that was refused or had expired.
   */
  observeBeforePeriodicRefresh(runId: string | undefined, hook: BeforePeriodicRefresh): () => void {
    const scope = normalizePoolRunId(runId) ?? ''
    const run = this.periodicHooks.get(scope) ?? new Set()
    this.periodicHooks.set(scope, run.add(hook))
    return () => {
      run.delete(hook)
      if (run.size === 0 && this.periodicHooks.get(scope) === run) this.periodicHooks.delete(scope)
    }
  }

  register(handle: string, registration: PersonaSessionRegistration, runId?: string): void {
    const effectiveRunId = normalizePoolRunId(runId ?? registration.runId)
    const slot = entrySlot(handle, effectiveRunId)
    // A registration replaces the identity wholesale: the prior identity's renewer, tenant scope, and error
    // listener never survive into the new session (a stale renewer would mint the old identity on the next 401).
    const entry = this.entries.get(slot) ?? this.emptyEntry(handle, effectiveRunId, registration)
    this.entries.set(slot, entry)
    entry.allowlist = [...registration.allowlist]
    if (registration.refresh) entry.refresh = registration.refresh
    else delete entry.refresh
    if (registration.tenantId !== undefined) entry.tenantId = registration.tenantId
    else delete entry.tenantId
    if (registration.onRefreshError) entry.onRefreshError = registration.onRefreshError
    else delete entry.onRefreshError
    // A stored session already past its end signed nobody in: the renewal that follows announces itself.
    const isOver = isSessionExpired(registration.session, this.policy.now(), EXPIRY_SKEW_MS)
    PersonaSessionPool.replaceLogin(entry, registration.session, isOver ? null : SIGN_IN)
  }

  /** An entry no login was put in yet. */
  private emptyEntry(
    handle: string,
    runId: string | undefined,
    { session }: PersonaSessionRegistration,
  ): PersonaSessionPoolEntry {
    return {
      key: personaPoolKey(handle, runId),
      ...(runId ? { runId } : {}),
      handle,
      session,
      allowlist: [],
      renewing: null,
      requestAsks: new AbortController(),
      renewingFor: null,
      announce: rotation => {
        for (const observer of this.observers.get(runId ?? '') ?? []) observer(rotation)
      },
      beforePeriodic: async signal => {
        for (const hook of [...(this.periodicHooks.get(runId ?? '') ?? [])])
          try {
            await hook({ handle, signal })
          } catch (err) {
            // What the hook could not show alive stays unverified, and the renewal voids it.
            if (err instanceof KillSwitchTrippedError) throw err
            reportCustodyFailure('refresh_listener')(err)
          }
      },
      generation: 0,
      refreshCount: 0,
      lastRefreshedAt: 0,
      consecutiveFailures: 0,
      nextRetryAt: 0,
      throttledUntil: 0,
      circuitOpenUntil: 0,
      refreshedGeneration: 0,
      succeededGeneration: 0,
      unauthorizedSinceRefresh: 0,
      policy: this.policy,
      clones: new Set(),
      retired: false,
    }
  }

  /**
   * The ONE place a login is replaced: the next generation begins, every back-off of the old one ends, and the run's
   * observers hear of it. `trigger` is `null` when nobody is to hear: the session is over already, or the caller
   * adopted the credential itself and heals its own state ({@link rotate}).
   */
  private static replaceLogin(
    entry: PersonaSessionPoolEntry,
    session: MintedPersonaSession,
    trigger: PersonaPoolRotation['trigger'] | null,
  ): void {
    entry.session = session
    entry.generation += 1
    entry.consecutiveFailures = 0
    entry.nextRetryAt = 0
    entry.throttledUntil = 0
    entry.circuitOpenUntil = 0
    if (trigger === null) return
    const generation = credentialGeneration(entry.generation)
    entry.announce({ handle: entry.handle, generation, session, trigger })
  }

  unregister(handle: string, runId?: string): void {
    const slot = entrySlot(handle, normalizePoolRunId(runId))
    const entry = this.entries.get(slot)
    if (!entry) return
    PersonaSessionPool.retire(entry)
    this.entries.delete(slot)
  }

  private static retire(entry: PersonaSessionPoolEntry): void {
    entry.retired = true
    for (const clone of entry.clones) clone.dispose()
  }

  /** Remove all session entries belonging to one run without touching concurrent runs. */
  unregisterRun(runId: string): void {
    const normalized = normalizePoolRunId(runId)
    if (!normalized) return
    for (const [slot, entry] of [...this.entries.entries()]) {
      if (entry.runId === normalized) {
        PersonaSessionPool.retire(entry)
        this.entries.delete(slot)
      }
    }
  }

  has(handle: string, runId?: string): boolean {
    return this.resolveEntry(handle, runId) !== undefined
  }

  generation(handle: string, runId?: string): CredentialGeneration {
    return credentialGeneration(this.resolveEntry(handle, runId)?.generation ?? 0)
  }

  session(handle: string, runId?: string): MintedPersonaSession | null {
    return this.resolveEntry(handle, runId)?.session ?? null
  }

  tenantId(handle: string, runId?: string): string | null {
    return this.resolveEntry(handle, runId)?.tenantId ?? null
  }

  refreshCount(handle: string, runId?: string): number {
    return this.resolveEntry(handle, runId)?.refreshCount ?? 0
  }

  /** The app throttled the last renewal, and its wait is not over: that renewal did not fail, it is still to come. */
  isThrottled(handle: string, runId?: string): boolean {
    return (this.resolveEntry(handle, runId)?.throttledUntil ?? 0) > this.policy.now()
  }

  isExpired(handle: string, runId?: string, skewMs = EXPIRY_SKEW_MS): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return true
    return isSessionExpired(entry.session, this.policy.now(), skewMs)
  }

  clone(handle: string, id?: string, runId?: string): PersonaSessionClone | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    return new PersonaSessionCloneImpl(entry.handle, entry, id)
  }

  /** Replace the shared credential without an upstream call (logout probe / token swap). */
  rotate(handle: string, session: MintedPersonaSession, runId?: string): number | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    PersonaSessionPool.replaceLogin(entry, session, null)
    return entry.generation
  }

  /**
   * An authenticated success observed under `generation`: a refreshed credential proved itself, so its failure
   * streak resets. A success for a superseded generation proves nothing about the current one (`false`).
   */
  noteSuccess(handle: string, generation: number, runId?: string): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry || generation !== entry.generation) return false
    entry.succeededGeneration = generation
    entry.consecutiveFailures = 0
    return true
  }

  async refresh(
    handle: string,
    trigger: RefreshTrigger,
    runId?: string,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return 'unknown'
    return PersonaSessionPool.refreshEntry(entry, trigger, options)
  }

  /** What a failure with a name costs the entry. */
  private static recordNamedFailure(entry: PersonaSessionPoolEntry, failure: SignInFailure): void {
    switch (failure.kind) {
      // An open page that reached nobody started no sign-in: the first request after that renews the session.
      case 'unreachable':
        if (failure.observation === null) return
        return PersonaSessionPool.pauseSignIns(entry)
      case 'no_turn':
      case 'session_unchecked':
        return PersonaSessionPool.pauseSignIns(entry)
      // A throttled refresh judged nothing: it waits as long as the server asked and never opens the circuit.
      case 'rate_limited': {
        const askedMs = (failure.retryAfterSec ?? 0) * 1_000
        const waitMs = Math.max(entry.policy.failureBackoffBaseMs, askedMs)
        entry.nextRetryAt = entry.policy.now() + waitMs
        entry.throttledUntil = entry.nextRetryAt
        return
      }
      case 'credentials_refused':
      case 'blocked':
      case 'origin_refused':
      case 'headers_unproven':
      case 'not_completed':
      case 'session_ended':
      case 'session_undecided':
        return PersonaSessionPool.recordRefreshFailure(entry)
      default:
        return assertNever(failure)
    }
  }

  /** A whole sign-in that nobody judged: the next one waits a moment, and it counts as no failure of the account. */
  private static pauseSignIns(entry: PersonaSessionPoolEntry): void {
    entry.nextRetryAt = entry.policy.now() + entry.policy.failureBackoffBaseMs
  }

  private static recordRefreshFailure(
    entry: PersonaSessionPoolEntry,
    now = entry.policy.now(),
  ): void {
    const policy = entry.policy
    entry.consecutiveFailures += 1
    const exp = Math.min(10, Math.max(0, entry.consecutiveFailures - 1))
    const backoffMs = Math.min(policy.failureBackoffMaxMs, policy.failureBackoffBaseMs * 2 ** exp)
    entry.nextRetryAt = now + backoffMs
    if (entry.consecutiveFailures >= policy.circuitBreakerThreshold) {
      entry.circuitOpenUntil = now + policy.circuitBreakerOpenMs
    }
  }

  static async refreshEntry(
    entry: PersonaSessionPoolEntry,
    trigger: RefreshTrigger,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const signal = options?.signal
    if (signal?.aborted) return 'aborted'
    const served = trigger.kind === 'expiry' ? trigger.servedGeneration : UNATTRIBUTED_GENERATION
    if (served !== UNATTRIBUTED_GENERATION && entry.generation > served) return 'already-fresh'
    const refresh = entry.refresh
    if (!refresh) return 'unknown'
    const joined = entry.renewing !== null
    const joinedFor = joined ? entry.renewingFor : trigger.kind
    entry.renewingFor = joinedFor
    if (!joined) entry.requestAsks = new AbortController()
    if (asksForRequest(trigger)) entry.requestAsks.abort()
    entry.renewing ??= PersonaSessionPool.runRefresh(entry, refresh, trigger).finally(() => {
      entry.renewing = null
    })
    try {
      const outcome = await untilSettledOrDetached(
        entry.renewing,
        signal,
        () => undefined,
        detached =>
          detached.reason instanceof KillSwitchTrippedError
            ? detached.reason
            : new BrowserRefreshAbortedError('Persona refresh caller detached.'),
      )
      // The renewal joined was asked for by the clock and found the credential still good; this caller saw it refused.
      if (outcome === 'unchanged' && trigger.kind === 'expiry' && joinedFor !== 'expiry')
        return await PersonaSessionPool.refreshEntry(entry, trigger, options)
      return joined && outcome === 'refreshed' ? 'already-fresh' : outcome
    } catch (err) {
      if (isPersonaRefreshCancellation(err, signal)) return 'aborted'
      throw err
    }
  }

  private static async runRefresh(
    entry: PersonaSessionPoolEntry,
    refresh: NonNullable<PersonaSessionPoolEntry['refresh']>,
    trigger: RefreshTrigger,
  ): Promise<PersonaSessionRefreshOutcome> {
    const force = trigger.kind === 'forced_remint'
    const policy = entry.policy
    const now = policy.now()
    if (entry.circuitOpenUntil > now) {
      return 'circuit-open'
    }
    if (entry.nextRetryAt > now) {
      return 'paced'
    }
    // The credential refreshed moments ago is itself rejected: pace it, never report the rejected credential as fresh.
    if (
      !force &&
      entry.lastRefreshedAt > 0 &&
      policy.minRefreshIntervalMs > 0 &&
      now - entry.lastRefreshedAt < policy.minRefreshIntervalMs
    )
      return 'paced'

    // A refreshed credential that reports unauthorized (past the pacing window) before ANY success is a failed
    // refresh. Apply its backoff before calling the renewer. Each generation is charged once toward the breaker.
    if (
      !force &&
      entry.refreshedGeneration === entry.generation &&
      entry.succeededGeneration !== entry.generation &&
      entry.unauthorizedSinceRefresh !== entry.generation
    ) {
      entry.unauthorizedSinceRefresh = entry.generation
      PersonaSessionPool.recordRefreshFailure(entry, now)
      if (entry.circuitOpenUntil > now) return 'circuit-open'
      if (entry.nextRetryAt > now) return 'paced'
    }

    const startGeneration = entry.generation
    // A rotate()/register()/unregister() while the renewer was in flight superseded the credential it renews: its
    // result (or failure) belongs to a dead generation and must neither overwrite the newer credential nor charge it.
    const superseded = (): PersonaSessionRefreshOutcome | null =>
      entry.retired ? 'unknown' : entry.generation !== startGeneration ? 'already-fresh' : null
    const tellListener = (why: RenewalError): void => {
      try {
        entry.onRefreshError?.(why)
      } catch (listenerErr) {
        reportCustodyFailure('refresh_listener')(listenerErr)
      }
    }
    let next: MintedPersonaSession
    try {
      if (trigger.kind === 'forced_remint' && trigger.reason === 'periodic_cadence') {
        await entry.beforePeriodic(entry.requestAsks.signal)
        const replaced = superseded()
        if (replaced) return replaced
      }
      const renewed = await refresh(trigger, entry.requestAsks.signal)
      const stale = superseded()
      if (isErr(renewed)) {
        if (!stale) PersonaSessionPool.recordNamedFailure(entry, renewed.error)
        tellListener(renewed.error)
        return stale ?? 'failed'
      }
      if (stale) return stale
      const minted = renewed.value
      if (minted === 'unchanged') return 'unchanged'
      if (!minted) {
        PersonaSessionPool.recordRefreshFailure(entry)
        return 'failed'
      }
      next = minted
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      if (isPersonaRefreshCancellation(err)) return 'aborted' // cancellation: no backoff, no warning
      const stale = superseded()
      if (!stale) PersonaSessionPool.recordRefreshFailure(entry)
      tellListener({ kind: 'threw', error: err })
      return stale ?? 'failed'
    }
    // The streak survives a refresh that replaced a never-successful refreshed generation.
    const priorRefreshDead = entry.unauthorizedSinceRefresh === entry.generation
    const streak = priorRefreshDead ? entry.consecutiveFailures : 0
    entry.refreshCount += 1
    entry.lastRefreshedAt = policy.now()
    entry.refreshedGeneration = entry.generation + 1
    PersonaSessionPool.replaceLogin(entry, next, trigger)
    entry.consecutiveFailures = streak
    return 'refreshed'
  }
}
