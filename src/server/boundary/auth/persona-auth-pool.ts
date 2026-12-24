/**
 * Persona session pool: the per-worker session clone pool with coordinated single-flight refresh.
 *
 * v6 replaces the v5 60 s per-persona global lockout with generation-based coordination:
 * - concurrent 401s from sibling clones join one upstream refresh (the entry's `joinRunRefreshFlight` flight; each
 *   caller detaches on its own signal and only the last pre-send detach aborts the renewer);
 * - a clone that saw an older generation is told "already fresh" and retries immediately;
 * - a clone logout/rotation is local to that clone and never cascades 401s to siblings;
 * - `rotate()` bumps the shared generation after an out-of-band rotation (logout probe,
 *   token swap) so sibling workers retry with the fresh credential instead of re-authenticating.
 */

import type {
  PersonaSessionClone,
  PersonaSessionPoolOptions,
  PersonaSessionRefreshOptions,
  PersonaSessionRefreshOutcome,
  PersonaSessionRegistration,
} from './persona-auth-types.ts'
import { randomUUID } from 'node:crypto'
import { PersonaRateLimitedError } from './persona-auth-types.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import { frameForSessionOrigin, isSessionExpired } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaStorageSnapshot,
} from '../custody/vault.ts'
import { isPersonaRefreshCancellation } from './refresh-abort.ts'
import { joinRunRefreshFlight, personaRefreshFlightKey } from './persona-refresh-flight.ts'
import { cookieCodec, promoteFlatSessionBundle } from './auth-credential-codec.ts'

interface ResolvedSessionPoolPolicy {
  minRefreshIntervalMs: number
  failureBackoffBaseMs: number
  failureBackoffMaxMs: number
  circuitBreakerThreshold: number
  circuitBreakerOpenMs: number
  now: () => number
  strictRunScope: boolean
}

const DEFAULT_SESSION_POOL_POLICY: ResolvedSessionPoolPolicy = {
  minRefreshIntervalMs: 5_000,
  failureBackoffBaseMs: 2_000,
  failureBackoffMaxMs: 60_000,
  circuitBreakerThreshold: 3,
  circuitBreakerOpenMs: 60_000,
  now: () => Date.now(),
  strictRunScope: false,
}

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

interface PersonaSessionPoolEntry {
  key: string
  runId?: string
  tenantId?: string | null
  handle: string
  session: MintedPersonaSession
  allowlist: string[]
  generation: number
  refresh?: (signal?: AbortSignal) => Promise<MintedPersonaSession | null>
  onRefreshError?: (error: unknown) => void
  /** This entry's single-flight key (unique per entry, so separate pools never share a flight). */
  flightKey: string
  refreshCount: number
  lastRefreshedAt: number
  consecutiveFailures: number
  nextRetryAt: number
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

export class PersonaSessionCloneImpl implements PersonaSessionClone {
  readonly id: string
  readonly handle: string
  readonly runId?: string
  private loggedOut = false
  /** Disposed (or its entry was unregistered): the clone fails closed and never serves the shared credential. */
  private disposed = false
  private localCookies: PersonaCookieRecord[] = []
  /** Pool generation the jarred `localCookies` were observed under (cleared once a refresh advances it). */
  private localCookiesGeneration: number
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
    this.localCookiesGeneration = entry.generation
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
    return this.loggedOut
  }

  private revoked(): boolean {
    return this.loggedOut || this.disposed || this.entry.retired
  }

  /** Stale pre-refresh Set-Cookie overlays must never overwrite freshly refreshed bundle cookies. */
  private dropStaleLocalCookies(): void {
    if (this.localCookiesGeneration === this.entry.generation) return
    this.localCookies = []
    this.localCookiesGeneration = this.entry.generation
  }

  private view(): MintedPersonaSession {
    this.lastServedGeneration = this.entry.generation
    this.dropStaleLocalCookies()
    if (!this.localCookies.length) return this.entry.session
    const base = this.entry.session
    const baseBundle = promoteFlatSessionBundle(base, this.entry.allowlist, base.headerName)
    const { bundle: _flatBundle, ...rest } = base
    const bundle = cookieCodec.merge(baseBundle, this.localCookies)
    return bundle ? { ...rest, bundle } : rest
  }

  headersFor(origin: string): Record<string, string> | null {
    if (this.revoked()) return null
    const frame = frameForSessionOrigin(
      this.view(),
      this.entry.allowlist,
      origin,
      this.entry.session.headerName,
    )
    if (!frame || !Object.keys(frame.headers).length) return null
    return frame.headers
  }

  storageFor(origin: string): PersonaStorageSnapshot | null {
    if (this.revoked()) return null
    return (
      frameForSessionOrigin(
        this.view(),
        this.entry.allowlist,
        origin,
        this.entry.session.headerName,
      )?.storage ?? null
    )
  }

  cookiesFor(origin: string): PersonaCookieRecord[] {
    if (this.revoked()) return []
    return (
      frameForSessionOrigin(
        this.view(),
        this.entry.allowlist,
        origin,
        this.entry.session.headerName,
      )?.cookies ?? []
    )
  }

  applySetCookie(origin: string, setCookieLines: readonly string[]): void {
    if (this.revoked()) return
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
    this.dropStaleLocalCookies()
    // One canonical jar identity (`Domain=.App.Example` and `app.example` are one scope), the same key `merge` uses.
    const replaced = new Set(next.map(cookieCodec.jarKey))
    this.localCookies = [
      ...this.localCookies.filter(existing => !replaced.has(cookieCodec.jarKey(existing))),
      ...next,
    ]
  }

  async reportUnauthorized(
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    if (this.loggedOut) return 'logged-out'
    if (this.disposed || this.entry.retired) return 'unknown'
    const observed = observedGeneration ?? this.seenGeneration
    const outcome = await this.entryPoolRefresh(observed, options)
    if (outcome === 'refreshed' || outcome === 'already-fresh') {
      this.seenGeneration = this.entry.generation
      this.lastServedGeneration = this.entry.generation
    }
    return outcome
  }

  private entryPoolRefresh(
    observed: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    // The pool owns the single-flight promise; this indirection keeps the clone bound to its entry.
    return PersonaSessionPool.refreshEntry(this.entry, observed, options)
  }

  logout(): void {
    this.loggedOut = true
    this.localCookies = []
    this.entry.clones.delete(this)
  }

  dispose(): void {
    this.disposed = true
    this.localCookies = []
    this.entry.clones.delete(this)
  }
}

export class PersonaSessionPool {
  private readonly entries = new Map<string, PersonaSessionPoolEntry>()
  private readonly policy: ResolvedSessionPoolPolicy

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
      strictRunScope: options.strictRunScope ?? DEFAULT_SESSION_POOL_POLICY.strictRunScope,
    }
  }

  private resolveEntry(handle: string, runId?: string): PersonaSessionPoolEntry | undefined {
    const normalized = normalizePoolRunId(runId)
    if (normalized) {
      return this.entries.get(entrySlot(handle, normalized))
    }
    const exact = this.entries.get(entrySlot(handle, undefined))
    if (exact) return exact
    if (this.policy.strictRunScope) return undefined
    // Backwards-compatible fallback ONLY when unambiguous (exactly one run holds this handle);
    // fail closed if multiple concurrent runs share the handle to prevent cross-run bleed.
    let matched: PersonaSessionPoolEntry | undefined
    let count = 0
    for (const entry of this.entries.values()) {
      if (entry.handle === handle) {
        matched = entry
        count += 1
        if (count > 1) return undefined
      }
    }
    return count === 1 ? matched : undefined
  }

  register(handle: string, registration: PersonaSessionRegistration, runId?: string): void {
    const effectiveRunId = normalizePoolRunId(runId ?? registration.runId)
    const slot = entrySlot(handle, effectiveRunId)
    const existing = this.entries.get(slot)
    if (existing) {
      // A registration replaces the identity wholesale: the prior identity's renewer, tenant scope, and error
      // listener never survive into the new session (a stale renewer would mint the old identity on the next 401).
      existing.session = registration.session
      existing.allowlist = [...registration.allowlist]
      if (registration.refresh) existing.refresh = registration.refresh
      else delete existing.refresh
      if (registration.tenantId !== undefined) existing.tenantId = registration.tenantId
      else delete existing.tenantId
      if (registration.onRefreshError) existing.onRefreshError = registration.onRefreshError
      else delete existing.onRefreshError
      existing.generation += 1
      existing.consecutiveFailures = 0
      existing.nextRetryAt = 0
      existing.circuitOpenUntil = 0
      return
    }
    this.entries.set(slot, {
      key: personaPoolKey(handle, effectiveRunId),
      ...(effectiveRunId ? { runId: effectiveRunId } : {}),
      ...(registration.tenantId !== undefined ? { tenantId: registration.tenantId } : {}),
      handle,
      session: registration.session,
      allowlist: [...registration.allowlist],
      flightKey: personaRefreshFlightKey('pool', { id: randomUUID() }),
      generation: 1,
      ...(registration.refresh ? { refresh: registration.refresh } : {}),
      ...(registration.onRefreshError ? { onRefreshError: registration.onRefreshError } : {}),
      refreshCount: 0,
      lastRefreshedAt: 0,
      consecutiveFailures: 0,
      nextRetryAt: 0,
      circuitOpenUntil: 0,
      refreshedGeneration: 0,
      succeededGeneration: 0,
      unauthorizedSinceRefresh: 0,
      policy: this.policy,
      clones: new Set(),
      retired: false,
    })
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

  generation(handle: string, runId?: string): number {
    return this.resolveEntry(handle, runId)?.generation ?? 0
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

  isExpired(handle: string, runId?: string, skewMs = 5_000): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return true
    return isSessionExpired(entry.session, this.policy.now(), skewMs)
  }

  clone(handle: string, id?: string, runId?: string): PersonaSessionClone | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    return new PersonaSessionCloneImpl(entry.handle, entry, id)
  }

  /** Log out one tracked clone; siblings and the shared credential are untouched. */
  logoutClone(handle: string, cloneId: string, runId?: string): boolean {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return false
    for (const clone of entry.clones) {
      if (clone.id === cloneId) {
        clone.logout()
        return true
      }
    }
    return false
  }

  /** Replace the shared credential without an upstream call (logout probe / token swap). */
  rotate(handle: string, session: MintedPersonaSession, runId?: string): number | null {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return null
    entry.session = session
    entry.generation += 1
    entry.consecutiveFailures = 0
    entry.nextRetryAt = 0
    entry.circuitOpenUntil = 0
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
    observedGeneration?: number,
    runId?: string,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const entry = this.resolveEntry(handle, runId)
    if (!entry) return 'unknown'
    return PersonaSessionPool.refreshEntry(entry, observedGeneration, options)
  }

  private static recordRefreshFailure(
    entry: PersonaSessionPoolEntry,
    now = entry.policy.now(),
    error?: unknown,
  ): void {
    const policy = entry.policy
    // A throttled refresh judged nothing: it waits as long as the server asked and never opens the circuit.
    if (error instanceof PersonaRateLimitedError) {
      const askedMs = (error.retryAfterSec ?? 0) * 1_000
      entry.nextRetryAt = now + Math.max(policy.failureBackoffBaseMs, askedMs)
      return
    }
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
    observedGeneration?: number,
    options?: PersonaSessionRefreshOptions,
  ): Promise<PersonaSessionRefreshOutcome> {
    const force = options?.force === true
    const signal = options?.signal
    if (signal?.aborted) return 'failed'
    if (!force && observedGeneration !== undefined && entry.generation > observedGeneration) {
      return 'already-fresh'
    }
    const refresh = entry.refresh
    if (!refresh) return 'unknown'
    try {
      // Concurrent callers join the starter's flight (and share its outcome); each detaches on its own signal.
      return await joinRunRefreshFlight(
        entry.flightKey,
        flight =>
          PersonaSessionPool.runRefresh(entry, refresh, observedGeneration, force, flight.signal),
        { persist: true, runId: entry.runId, signal },
      )
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      if (isPersonaRefreshCancellation(err, signal)) return 'failed' // this caller detached: no backoff, no warning
      throw err
    }
  }

  private static async runRefresh(
    entry: PersonaSessionPoolEntry,
    refresh: NonNullable<PersonaSessionPoolEntry['refresh']>,
    observedGeneration: number | undefined,
    force: boolean,
    signal: AbortSignal,
  ): Promise<PersonaSessionRefreshOutcome> {
    const policy = entry.policy
    const now = policy.now()
    if (entry.circuitOpenUntil > now) {
      return 'circuit-open'
    }
    if (entry.nextRetryAt > now) {
      return 'paced'
    }
    if (
      !force &&
      entry.lastRefreshedAt > 0 &&
      policy.minRefreshIntervalMs > 0 &&
      now - entry.lastRefreshedAt < policy.minRefreshIntervalMs
    ) {
      // A refresh already completed moments ago:
      // - callers omitting observedGeneration (legacy broker retries) retry with the fresh credential
      // - callers that already observed the latest generation are paced without thrashing the IdP.
      return observedGeneration === undefined ? 'already-fresh' : 'paced'
    }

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
    try {
      const next = await refresh(signal)
      const stale = superseded()
      if (stale) return stale
      if (!next) {
        PersonaSessionPool.recordRefreshFailure(entry)
        return 'failed'
      }
      // The streak survives a refresh that replaced a never-successful refreshed generation.
      const priorRefreshDead = entry.unauthorizedSinceRefresh === entry.generation
      entry.session = next
      entry.generation += 1
      entry.refreshedGeneration = entry.generation
      entry.refreshCount += 1
      entry.lastRefreshedAt = policy.now()
      if (!priorRefreshDead) entry.consecutiveFailures = 0
      entry.nextRetryAt = 0
      entry.circuitOpenUntil = 0
      return 'refreshed'
    } catch (err) {
      if (err instanceof KillSwitchTrippedError) throw err
      if (isPersonaRefreshCancellation(err, signal)) return 'failed' // cancellation: no backoff, no warning
      const stale = superseded()
      if (!stale) PersonaSessionPool.recordRefreshFailure(entry, policy.now(), err)
      try {
        entry.onRefreshError?.(err)
      } catch {
        /* ignore listener errors */
      }
      return stale ?? 'failed'
    }
  }
}
