/**
 * Process-wide, per-persona refresh single-flight (`joinRunRefreshFlight`): the ONE credential flight of the JSON
 * renewer and the browser-session renewer (per `secretPath`, isolation mints included), and the session keeper's
 * per-login recovery flight. A credential re-login after a rejected grant runs outside the grant's flight.
 *
 * Each `authenticatePersona()` call builds its own refresh closure, so a closure-local in-flight guard cannot stop a
 * run's background refresher, a 401 reauth on another run, and a `control` isolation mint from replaying the same
 * rotating, single-use refresh token (or the same stored browser `storageState`) concurrently. State is keyed by
 * {@link personaRefreshFlightKey}:
 *   - `flight`: the in-flight refresh, cleared in `finally`. Callers of the SAME run join it (ref-counted waiters, each
 *     with its own cancellation signal); a caller from another run waits for it to settle and then runs its own task,
 *     so flights for one key never overlap and one run's abort or kill-switch trip never cancels another run's flight;
 *   - pre-send abort only: a waiter whose signal fires detaches alone. The flight's own signal aborts only once EVERY
 *     waiter detached while the task is still pre-send. After `commitSend()` the upstream exchange is on the wire and
 *     the task runs to completion (persisting the rotated token) even with zero waiters, so a single-use rotating
 *     refresh token is never burned by an abort racing the response;
 *   - `refreshToken`: the newest rotated refresh token, so every closure replays only that one;
 *   - `runs`: owning runs. A run becomes one when it signs in or asks for a flight, never by an answer. A key is dropped
 *     once it has no flight and no owning run, and run disposal (`registerRunDisposer`) releases ownership so rotated
 *     tokens never outlive their runs.
 */
import { registerRunDisposer } from '../../run-disposers.ts'
import { BrowserRefreshAbortedError } from './refresh-abort.ts'
import { attachRefCountedWaiter, untilSettledOrDetached } from '../../core/async/ref-counted-flight.ts'
import type { RefCountedFlight } from '../../core/async/ref-counted-flight.ts'
import { deriveExpRefreshSchedule } from './observed-custody-manifest.ts'
import type { ExpRefreshSchedule } from './observed-custody-manifest.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { personaRefreshIntervalSec } from '../../../domain.ts'

/** Handed to a flight task: the flight-owned signal and the send commit point. */
export interface RefreshFlightControl {
  /** Aborts only while pre-send, once every waiter detached; never aborts after {@link commitSend}. */
  readonly signal: AbortSignal
  /** Upstream send commit point: throws the abort reason if already aborted, else makes the flight non-abortable. */
  commitSend(): void
  /** The answer brought a new refresh token: the runs that still own the credential have it from now on. */
  rotated(token: string): void
}

export interface RefreshFlightJoinOptions {
  /** False for non-persisting flights (isolation mints); a persisting caller never joins one. */
  readonly persist: boolean
  /** Ref-count scope: only callers of the same run join one flight. */
  readonly runId: string | undefined
  /** This waiter's own cancellation: it detaches the waiter, never the flight (unless it was the last pre-send). */
  readonly signal: AbortSignal | undefined
}

/** Counter bumped when a waiter joins a same-run flight with a cancellation signal other than the starter's. */
export const JOINED_INDEPENDENT_SIGNAL_COUNTER = 'persona_auth.refresh_flight.joined_independent_signal'

interface PersonaRefreshFlight extends RefCountedFlight<unknown> {
  /** The task itself (settles when upstream completes), independent of any waiter. */
  promise: Promise<unknown>
  persist: boolean
  runId: string | undefined
  starterSignal: AbortSignal | undefined
  controller: AbortController
  sent: boolean
}

interface PersonaRefreshState {
  flight?: PersonaRefreshFlight | undefined
  refreshToken?: string
  runs: Set<string>
}

const refreshStateByCredential = new Map<string, PersonaRefreshState>()
const joinedIndependentSignalByRun = new Map<string, number>()

registerRunDisposer('persona-auth:refresh-flights', runId => {
  joinedIndependentSignalByRun.delete(runId)
  for (const [key, state] of refreshStateByCredential) {
    state.runs.delete(runId)
    if (!state.flight && state.runs.size === 0) refreshStateByCredential.delete(key)
  }
})

function stateFor(key: string, runId?: string): PersonaRefreshState {
  let state = refreshStateByCredential.get(key)
  if (!state) {
    state = { runs: new Set() }
    refreshStateByCredential.set(key, state)
  }
  if (runId) state.runs.add(runId)
  return state
}

function releaseIfIdle(key: string, state: PersonaRefreshState): void {
  if (!state.flight && state.runs.size === 0 && refreshStateByCredential.get(key) === state) {
    refreshStateByCredential.delete(key)
  }
}

function canJoin(flight: PersonaRefreshFlight, options: RefreshFlightJoinOptions): boolean {
  return (
    flight.runId === options.runId &&
    !flight.controller.signal.aborted &&
    (flight.persist || !options.persist)
  )
}

function abortReason(signal: AbortSignal): Error {
  return signal.reason instanceof Error
    ? signal.reason
    : new BrowserRefreshAbortedError('Persona refresh waiter detached.', { cause: signal.reason })
}

/** Stable single-flight key for one persona credential and adapter family. */
export function personaRefreshFlightKey(adapter: string, persona: { id: string; secretPath?: string }): string {
  return `${adapter}:${persona.secretPath || `persona:${persona.id}`}`
}

function attach<T>(flight: PersonaRefreshFlight, options: RefreshFlightJoinOptions): Promise<T> {
  // The last waiter detaching pre-send aborts the flight; a post-send flight runs on with zero waiters.
  return attachRefCountedWaiter<T>(flight, options.signal, { canAbort: () => !flight.sent, abortReason })
}

/**
 * Run `task` as the single in-flight refresh for `key`, or join the same run's flight as a ref-counted waiter.
 *
 * A caller of another run (or a persisting caller facing a non-persisting flight, whose rotated material would be
 * lost) waits — detachable by its own signal — for the flight to settle, ignoring its outcome, and then runs its own.
 */
export function joinRunRefreshFlight<T>(
  key: string,
  task: (control: RefreshFlightControl) => Promise<T>,
  options: RefreshFlightJoinOptions,
): Promise<T> {
  if (!options.signal?.aborted) stateFor(key, options.runId)
  return runOrJoin(key, task, options)
}

/** Takes no ownership: a caller that waited for another flight may belong to a run that ended meanwhile. */
function runOrJoin<T>(
  key: string,
  task: (control: RefreshFlightControl) => Promise<T>,
  options: RefreshFlightJoinOptions,
): Promise<T> {
  if (options.signal?.aborted) return Promise.reject(abortReason(options.signal))
  const state = stateFor(key)
  const existing = state.flight
  if (existing && canJoin(existing, options)) {
    if (options.runId && options.signal !== existing.starterSignal) {
      joinedIndependentSignalByRun.set(options.runId, (joinedIndependentSignalByRun.get(options.runId) ?? 0) + 1)
    }
    return attach<T>(existing, options)
  }
  if (existing) {
    const settled = Promise.allSettled([existing.promise]).then(() => undefined)
    return untilSettledOrDetached(settled, options.signal, () => undefined, abortReason).then(() =>
      runOrJoin(key, task, options),
    )
  }
  const controller = new AbortController()
  const flight: PersonaRefreshFlight = {
    promise: Promise.resolve(),
    persist: options.persist,
    runId: options.runId,
    starterSignal: options.signal,
    controller,
    sent: false,
    waiters: 0,
  }
  const control: RefreshFlightControl = {
    signal: controller.signal,
    commitSend() {
      if (controller.signal.aborted) throw abortReason(controller.signal)
      flight.sent = true
    },
    rotated(token) {
      state.refreshToken = token
    },
  }
  // Register before starting: a synchronously-throwing task still hits `finally` and unregisters.
  state.flight = flight
  flight.promise = (async () => {
    try {
      return await task(control)
    } finally {
      if (state.flight === flight) state.flight = undefined
      releaseIfIdle(key, state)
    }
  })()
  return attach<T>(flight, options)
}

/** Read and reset the run's {@link JOINED_INDEPENDENT_SIGNAL_COUNTER} tally (emitted when its refreshers stop). */
export function drainJoinedIndependentSignalCount(runId: string): number {
  const count = joinedIndependentSignalByRun.get(runId) ?? 0
  joinedIndependentSignalByRun.delete(runId)
  return count
}

/** Latest rotated refresh token recorded for `key`, else `fallback` (the closure's login-time token). */
export function latestPersonaRefreshToken(key: string, fallback: string | null): string | null {
  return refreshStateByCredential.get(key)?.refreshToken ?? fallback
}

/**
 * Record the refresh token `runId` signed in with, so every closure of `key` replays only the newest one.
 * Run-less recordings are not retained once idle (the caller's closure keeps its own copy).
 */
export function recordPersonaRefreshToken(key: string, token: string | null | undefined, runId?: string): void {
  if (!token) return
  const state = stateFor(key, runId)
  state.refreshToken = token
  releaseIfIdle(key, state)
}

/** One persona refresh cadence: the credential's own JWT `exp` refresh point, a fixed interval, or no refresh loop. */
export type AuthRefreshCadence =
  | { readonly kind: 'exp'; readonly schedule: ExpRefreshSchedule }
  | { readonly kind: 'fixed'; readonly intervalMs: number }
  | { readonly kind: 'none' }

export type AuthRefreshStrategy = 'json' | 'browser_session' | 'imported'

/**
 * Per-strategy cadence band an `exp` refresh point is clamped into (seconds) and the `exp`-less interval (`null`: no
 * loop). JSON bearer refresh is a cheap token POST; a browser re-mint relaunches Chromium, so a non-rotating JWT never
 * turns into a relaunch storm; an imported credential only re-reads custody, so without an `exp` there is nothing to
 * schedule.
 */
const REFRESH_CADENCE_BAND: Readonly<
  Record<AuthRefreshStrategy, { readonly minSec: number; readonly maxSec: number; readonly expLessSec: number | null }>
> = Object.freeze({
  json: { minSec: 60, maxSec: 900, expLessSec: 60 },
  browser_session: { minSec: 30, maxSec: 240, expLessSec: 240 },
  imported: { minSec: personaRefreshIntervalSec.min, maxSec: personaRefreshIntervalSec.max, expLessSec: null },
})

/**
 * THE refresh cadence of every login strategy: an operator-configured interval wins, else the earliest live JWT
 * credential's `iat`/`exp` refresh point (`deriveExpRefreshSchedule`, which emits `auth.exp_refresh.scheduled`), else the
 * strategy's `exp`-less interval. An imported credential schedules only from an `exp` (configured or not).
 */
export function resolveRefreshCadence(
  strategy: AuthRefreshStrategy,
  input: { readonly credentials: Iterable<string>; readonly configuredSec?: number | undefined; readonly nowMs: number },
): AuthRefreshCadence {
  const schedule = deriveExpRefreshSchedule(input.credentials, input.nowMs)
  if (strategy === 'imported' && !schedule) return { kind: 'none' }
  if (input.configuredSec !== undefined) return { kind: 'fixed', intervalMs: input.configuredSec * 1000 }
  if (schedule) return { kind: 'exp', schedule }
  const { expLessSec } = REFRESH_CADENCE_BAND[strategy]
  return expLessSec === null ? { kind: 'none' } : { kind: 'fixed', intervalMs: expLessSec * 1000 }
}

/** The refresher interval (seconds) of a cadence: an `exp` point clamped into the strategy band; `undefined` = none. */
export function refreshIntervalSecOf(strategy: AuthRefreshStrategy, cadence: AuthRefreshCadence): number | undefined {
  switch (cadence.kind) {
    case 'none':
      return undefined
    case 'fixed':
      return Math.ceil(cadence.intervalMs / 1000)
    case 'exp': {
      const { minSec, maxSec } = REFRESH_CADENCE_BAND[strategy]
      return Math.max(minSec, Math.min(maxSec, Math.ceil(cadence.schedule.intervalMs / 1000)))
    }
    default:
      return assertNever(cadence)
  }
}
