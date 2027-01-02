/**
 * C99 M2 typed persona recovery: every broker-triggered re-auth, isolated re-mint, and custody heal settles ONE
 * exhaustive {@link PersonaRecoveryOutcome}. A thrown re-auth handler is surfaced
 * (`broker.persona_reauth.failed_surfaced`) and settles `failed` with its secret-free error class, never an erased
 * `false`; a `KillSwitchTrippedError` propagates immediately (an operator halt is never a recovery failure).
 */
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import {
  BROKER_REAUTH_DEADLINE_MS,
  type IsolatedSessionCache,
  type LoginUniverse,
  loginIn,
  type MintIsolatedSessionHandler,
  type ServedIsolatedLogin,
} from '../../broker-session-isolation.ts'
import type { ForkBounce } from '../auth/fork-session-contracts.ts'
import { type ReauthOutcome, reauthErrorClass } from '../auth/session-liveness.ts'
import { ASKED_BY_HOST } from '../auth/sign-in-marks.ts'
import type { UnisolatableReason } from '../auth/isolated-mint-target.ts'
import type { CredentialGeneration, RefreshTrigger } from '../auth/persona-auth-types.ts'
import type { BrokerReauthHandler } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

export type RecoveredCredential = 'rotated' | 'current' | ForkBounce

/**
 * `recovered`: retry with `rebuilt` persona headers (`null` = the persona's current credential); `credential`: this
 * recovery `rotated` the login, the `current` one already postdates the rejected request, or it is the first on its fork ({@link ForkBounce}): the
 * fork had refused its clone's copy of the shared session. `unconfigured`: the broker-wide re-auth has no replayable
 * refresh for the persona. `aborted`: the caller signal fired first, or the
 * re-auth deadline did and the renewal runs on. `unisolatable`: the persona has no login of its own to replay (`why`).
 * `session_lives`: the account's check page still serves the session, so nothing was renewed. `throttled`: the app let
 * nobody sign in just now, which judged nothing. `failed`: declined (`errorClass` null) or threw (its secret-free class).
 */
export type PersonaRecoveryOutcome =
  | {
      readonly kind: 'recovered'
      readonly rebuilt: Record<string, string> | null
      readonly credential: RecoveredCredential
    }
  | { readonly kind: 'unconfigured' }
  | { readonly kind: 'aborted' }
  | { readonly kind: 'session_lives' }
  | { readonly kind: 'throttled' }
  | { readonly kind: 'unisolatable'; readonly why: UnisolatableReason }
  | { readonly kind: 'failed'; readonly errorClass: string | null }

/** A recovery path declined without an error (no liveness template, paced, not dead, no credential to adopt). */
export const NOT_RECOVERED: PersonaRecoveryOutcome = { kind: 'failed', errorClass: null }

export const SESSION_LIVES: PersonaRecoveryOutcome = { kind: 'session_lives' }

/** A recovery retrying with `rebuilt` persona headers (`null` = the persona's current credential). */
export const recoveredWith = (
  rebuilt: Record<string, string> | null,
  credential: RecoveredCredential = 'current',
): PersonaRecoveryOutcome => ({ kind: 'recovered', rebuilt, credential })

/** The handler's typed {@link ReauthOutcome} as a recovery (a refreshed credential is rebuilt by the caller). */
function reauthRecovery(outcome: ReauthOutcome): PersonaRecoveryOutcome {
  switch (outcome.kind) {
    case 'refreshed':
      return recoveredWith(null, 'rotated')
    case 'already_fresh':
      return recoveredWith(null, 'current')
    case 'unchanged':
      return NOT_RECOVERED
    case 'skipped':
      if (outcome.reason === 'no_handler') return { kind: 'unconfigured' }
      if (outcome.reason === 'throttled') return { kind: 'throttled' }
      return outcome.reason === 'aborted' ? { kind: 'aborted' } : NOT_RECOVERED
    case 'failed':
      return { kind: 'failed', errorClass: outcome.errorClass ?? outcome.reason }
    default: {
      const unhandled: never = outcome
      throw new Error(`unhandled re-auth outcome: ${JSON.stringify(unhandled)}`)
    }
  }
}

/** Run event sink of a surfaced re-auth throw (`null` run key = the broker's default scope). */
export interface PersonaReauthSurface {
  readonly store: Pick<SecondOrderStore, 'event'> | undefined
  readonly runKey: string | null
}

/** The broker's surface for one run scope key (`default` = no run). */
export const reauthSurface = (
  store: PersonaReauthSurface['store'],
  runKey: string,
): PersonaReauthSurface => ({ store, runKey: runKey === 'default' ? null : runKey })

/** One broker-triggered persona re-auth call (`signal` bounds it; `surface` receives a thrown handler's class). */
export interface BrokerReauthCall {
  readonly handler: BrokerReauthHandler
  readonly personaHandle: string
  readonly runId: string | undefined
  readonly origin: string | undefined
  readonly trigger: RefreshTrigger
  readonly signal: AbortSignal | undefined
  readonly surface: PersonaReauthSurface
}

/** Invoke the re-auth handler once: typed outcome, surfaced throw, or a propagated kill-switch trip. */
export async function invokeBrokerReauth(call: BrokerReauthCall): Promise<PersonaRecoveryOutcome> {
  const { handler, personaHandle, runId, origin, trigger, signal, surface } = call
  let outcome: ReauthOutcome
  try {
    outcome = await handler(personaHandle, runId, origin, {
      trigger,
      ...(signal ? { signal } : {}),
    })
  } catch (err) {
    if (err instanceof KillSwitchTrippedError) throw err
    const errorClass = reauthErrorClass(err)
    surface.store?.event(
      surface.runKey,
      'broker.persona_reauth.failed_surfaced',
      `Re-auth of persona "${personaHandle}" threw (${errorClass}); the exchange is not retried.`,
      { persona: personaHandle, errorClass, ...(origin !== undefined ? { origin } : {}) },
    )
    return { kind: 'failed', errorClass }
  }
  return reauthRecovery(outcome)
}

export async function refreshBrokerPersonaHeadersForRetry(params: {
  runId: string
  reauthRunId?: string
  initialOrigin: string
  urlOrigin: string
  personaHandle: string
  isolatedKey: string | null
  isolatedSessions: IsolatedSessionCache
  /** The isolated login the rejected exchange rode (`null` = the shared session): a newer cached one is reused. */
  servedIsolated: ServedIsolatedLogin | null
  mintIsolatedSession?: MintIsolatedSessionHandler
  /** Where `isolatedKey` logs in (a fork session: its fork only, never the live target). */
  universe: LoginUniverse
  reauthHandler?: BrokerReauthHandler
  /** Pool generation the rejected exchange's shared credential was built from. */
  servedGeneration: CredentialGeneration
  /** Caller-bound exchange signal: the re-auth settles `aborted` once it (or the re-auth deadline) aborts. */
  callerSignal?: AbortSignal | undefined
  surface: PersonaReauthSurface
  rebuildSharedHeaders: () => Record<string, string> | null
  /** `reusedMintedAt`: the login time of a reused isolated login (`null` = the credential is new to every jar). */
  clearJarCookies: (rebuilt: Record<string, string> | null, reusedMintedAt: number | null) => void
}): Promise<PersonaRecoveryOutcome> {
  const {
    runId,
    initialOrigin,
    personaHandle,
    isolatedKey,
    isolatedSessions,
    mintIsolatedSession,
  } = params
  const { reauthHandler, callerSignal } = params
  if (isolatedKey) {
    // The broker-wide re-auth replaces the LIVE shared session: never a stand-in for an isolated or fork login.
    if (!mintIsolatedSession) return { kind: 'unconfigured' }
    if (callerSignal?.aborted) return { kind: 'aborted' }
    // The login hears of the caller's signal only: one slower than the deadline runs on, and the next exchange rides it.
    const reminted = await settleBeforeAbort(
      isolatedSessions.remint(
        { runId, sessionKey: isolatedKey, personaHandle, origin: initialOrigin },
        // An exchange with no known login of its own never vouches for a cached one.
        params.servedIsolated ?? { mintedAt: Number.POSITIVE_INFINITY, deadSince: null },
        loginIn(mintIsolatedSession, params.universe, ASKED_BY_HOST),
        callerSignal,
      ),
      brokerReauthSignal(callerSignal),
    )
    if (reminted.kind === 'aborted') return reminted
    // A thrown or faulted re-login keeps its error class (audited by the sentinel); a persona without one says why.
    if (reminted.kind === 'mint_failed') return { kind: 'failed', errorClass: reminted.error }
    if (reminted.kind === 'unisolatable') return { kind: 'unisolatable', why: reminted.why }
    const { headers, fresh, mintedAt } = reminted.lookup
    params.clearJarCookies(headers, fresh ? null : mintedAt)
    return recoveredWith(headers, 'rotated')
  }
  if (!reauthHandler) return NOT_RECOVERED
  if (callerSignal?.aborted) return { kind: 'aborted' }
  // The deadline only stops the waiting: the handler sees the caller's signal, and a slow re-login runs to its commit.
  const waiting = brokerReauthSignal(callerSignal)
  const call = {
    handler: reauthHandler,
    personaHandle,
    runId: params.reauthRunId,
    origin: params.urlOrigin,
    trigger: { kind: 'expiry', servedGeneration: params.servedGeneration } as const,
  }
  const settled = await settleBeforeAbort(
    invokeBrokerReauth({ ...call, signal: callerSignal, surface: params.surface }),
    waiting,
  )
  if (waiting.aborted || settled.kind !== 'recovered')
    return waiting.aborted ? { kind: 'aborted' } : settled
  const rebuilt = params.rebuildSharedHeaders()
  params.clearJarCookies(rebuilt, null)
  return recoveredWith(rebuilt, settled.credential)
}

/** Bound of one exchange's wait for a re-auth: the caller's signal (when bound) plus the re-auth deadline. */
function brokerReauthSignal(callerSignal?: AbortSignal): AbortSignal {
  const deadline = AbortSignal.timeout(BROKER_REAUTH_DEADLINE_MS)
  return callerSignal ? AbortSignal.any([callerSignal, deadline]) : deadline
}

/** Settle with `pending` (a rejection propagates), or `aborted` once `signal` fires first (listener always removed). */
function settleBeforeAbort<T>(
  pending: Promise<T>,
  signal: AbortSignal,
): Promise<T | { readonly kind: 'aborted' }> {
  return new Promise((resolve, reject) => {
    const onAbort = (): void => resolve({ kind: 'aborted' })
    signal.addEventListener('abort', onAbort, { once: true })
    void pending.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort))
  })
}
