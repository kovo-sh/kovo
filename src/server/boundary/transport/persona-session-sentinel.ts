/**
 * Always-on persona session sentinel (split out of `persona-auth-custody.ts`): every persona-bound response feeds the
 * session keeper and the run's {@link PersonaAuthCustody}; an expiry runs the session's recovery. An isolated session
 * feeds only the account-level custody (caller-relative own principal ids, authenticated mark) and, when its re-login
 * fails on a previously authenticated account, degrades and fences the account (`persona_degraded`).
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { PersonaSessionKeeper, SessionExpirySignal } from '../auth/session-liveness.ts'
import type { CustodyExchange, PersonaAuthCustody, PersonaReauth } from './persona-auth-custody.ts'
import { type PersonaRecoveryOutcome, recoveredWith } from './broker-reauth-recovery.ts'
import {
  type CustodyHost,
  exchangeSessionEnd,
  sessionExpiryTrigger,
} from './persona-custody-host.ts'
import { callerCarrierRejected } from './persona-caller-carrier.ts'
import type { PersonaRoundLease } from './persona-round-lease.ts'

/** A shared persona whose broker-wide re-auth reported no replayable refresh: its death is unrecoverable. */
const NO_REFRESH_HANDLER: PersonaReauth = {
  kind: 'static_unrecoverable',
  reason: 'no_refresh_handler',
}

/** Seam event of every request-context soft-200 RPC session-expiry detection (keeper decision attached). */
export const SOFT200_RPC_REAUTH_CHECKED_EVENT = 'broker.soft200_rpc_reauth_checked'

/** One persona-bound exchange's session sentinel inputs (the broker binds its keeper, custody and refresh paths). */
export interface PersonaSessionSentinel {
  readonly keeper: PersonaSessionKeeper
  readonly custody: PersonaAuthCustody
  readonly exchange: CustodyExchange
  readonly signal: SessionExpirySignal
  /**
   * The isolated round lease the exchange rides (`null` = the shared persona session): no shared custody beyond
   * own-principal ids + the account's degraded fence. Only a `rotatable` lease re-mints its login on expiry; a fixed
   * pair (single-session / unisolatable) never logs in again under its sibling.
   */
  readonly lease: PersonaRoundLease | null
  /** The caller explicitly opted this request into ending its own session (`allowSessionDestructive`). */
  readonly callerRevocation: boolean
  /** False for `disableAutoReauth` requests and retries / probes that already re-authed. */
  readonly autoReauth: boolean
  /** A custody liveness probe never feeds the custody it is confirming. */
  readonly livenessProbe: boolean
  readonly response: {
    readonly headers: NonNullable<HeaderBag>
    readonly body: string
    readonly mediaType: string
  }
  readonly personaHeaders: NonNullable<HeaderBag> | undefined
  readonly host: CustodyHost
  /** The broker-wide re-auth (or the isolated re-mint), bound to the shared flight's signal; `null` when none is wired. */
  readonly refresh: ((flightSignal: AbortSignal) => Promise<PersonaRecoveryOutcome>) | null
  /** This exchange's own cancellation: it detaches this caller from a shared refresh flight, never the flight itself. */
  readonly callerSignal: AbortSignal | undefined
  /** The origin this exchange's persona headers were built for (a joiner of another origin's flight rebuilds its own). */
  readonly initialOrigin: string
  /** A joiner's jar was not cleared by the shared refresh: drop its stale refreshed cookies too. */
  readonly clearJoinedJar: (rebuilt: Record<string, string> | null) => void
}

/**
 * Always-on persona session sentinel: every persona response feeds the keeper and the shared-session custody, handler
 * or not. On an expiry an isolated session re-mints and a shared one without a run-bound `PersonaReauth` runs the
 * broker-wide re-auth, single-flighted per SESSION; otherwise (static / arena, run-bound ADT, failed refresh) the
 * custody confirms death on the persona's known-good liveness endpoint, then adopts an escrowed credential, re-mints,
 * or publishes ONE `[auth_degraded]`. `null` when no refresh applies.
 */
export async function runPersonaSessionSentinel(
  x: PersonaSessionSentinel,
): Promise<PersonaRecoveryOutcome | null> {
  const { keeper, custody, exchange, signal, host } = x
  const isolated = x.lease !== null
  const { personaKey, template, handle } = exchange
  if (!signal.expired) {
    if (!keeper.noteSuccess(personaKey, template))
      host.event(
        'broker.session_keeper_budget_truncated',
        'Session keeper template budget reached.',
        {
          omittedTemplates: keeper.stats().omittedTemplates,
        },
      )
    if (x.livenessProbe) return null
    if (isolated) custody.observeIsolated(exchange, x.response, host)
    else custody.observe(exchange, x.response, host)
    return null
  }
  // Only a declared revocation suppresses; any other expiry (a cookie-clearing one included) refreshes.
  const ended = exchangeSessionEnd({ callerRevocation: x.callerRevocation })
  const trigger = x.autoReauth ? sessionExpiryTrigger(signal.reason, ended) : null
  // An expected 401 (auth mutation, `disableAutoReauth`, post-reauth retry) is no session evidence: no re-fence.
  if (trigger === null) return null
  // A caller-set credential override's rejection is that credential's evidence, never the persona session's.
  if (callerCarrierRejected(exchange, host)) return null
  custody.rearmDegradedFence(exchange, host)
  // One custody generation for every shared-session recovery path (broker-wide re-auth included).
  const stale = isolated ? null : custody.retryStaleGeneration(exchange, x.personaHeaders, host)
  if (stale) return stale
  const decision = keeper.gate(personaKey, template, trigger)
  if (trigger === 'soft200')
    host.event(
      SOFT200_RPC_REAUTH_CHECKED_EVENT,
      `Soft-200 RPC session expiry for persona "${handle}" (${decision.reason}).`,
      {
        persona: handle,
        status: exchange.status,
        ...decision,
        ...keeper.stats(),
      },
    )
  if (!decision.refresh) return null
  if (x.lease !== null && !x.lease.rotatable) return null
  let runReauth = isolated ? undefined : custody.reauthFor(exchange.runKey, handle)
  const refresh = x.refresh
  if (!runReauth && refresh) {
    const mintStartedAt = host.now()
    // The shared heal runs INSIDE the flight: exactly one custody generation per refresh, whoever joins or detaches.
    const flight = await keeper.refresh(
      personaKey,
      async flightSignal => {
        const settled = await refresh(flightSignal)
        if (settled.kind === 'recovered' && !isolated) custody.noteRefreshed(exchange, host)
        return { settled, origin: x.initialOrigin }
      },
      x.callerSignal,
    )
    // This caller's own abort is no session evidence: the shared refresh runs on for the remaining joiners.
    if (flight.kind === 'aborted') return { kind: 'aborted' }
    const { joined } = flight
    let result = flight.result.settled
    const ok = result.kind === 'recovered'
    if (joined && result.kind === 'recovered') {
      x.clearJoinedJar(result.rebuilt)
      // The leader's headers were built for ITS origin: a shared joiner of another origin rebuilds for its own.
      if (!isolated && flight.result.origin !== x.initialOrigin) result = recoveredWith(null)
    }
    if (ok && isolated && !joined)
      await custody.probeSessionConcurrency(exchange, mintStartedAt, host, null)
    if (isolated) custody.isolatedRelogin(exchange, result, host)
    if (ok || isolated) return result
    if (result.kind === 'unconfigured') runReauth = NO_REFRESH_HANDLER
  }
  if (isolated) return null
  const refreshFailed = !runReauth && x.refresh !== null
  const recovery = await keeper.refresh(
    personaKey,
    () =>
      custody.recover(exchange, signal.reason, x.personaHeaders, runReauth, refreshFailed, host),
    x.callerSignal,
  )
  return recovery.kind === 'settled' && recovery.result.kind === 'recovered'
    ? recovery.result
    : null
}
