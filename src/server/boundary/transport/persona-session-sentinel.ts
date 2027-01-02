/**
 * Always-on persona session sentinel (split out of `persona-auth-custody.ts`): every persona-bound response feeds the
 * session keeper and the run's {@link PersonaAuthCustody}; an expiry runs the session's recovery. An isolated session
 * feeds only the account-level custody (caller-relative own principal ids, authenticated mark) and, when its re-login
 * fails on a previously authenticated account, degrades and fences the account (`persona_degraded`).
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type {
  KeeperRefreshResult,
  PersonaSessionKeeper,
  SessionExpirySignal,
} from '../auth/session-liveness.ts'
import type { CustodyExchange, PersonaAuthCustody, PersonaReauth } from './persona-auth-custody.ts'
import {
  type PersonaRecoveryOutcome,
  recoveredWith,
  SESSION_LIVES,
} from './broker-reauth-recovery.ts'
import {
  type CustodyHost,
  exchangeSessionEnd,
  sessionExpiryTrigger,
} from './persona-custody-host.ts'
import { personaLoginKey } from './broker-session-generations.ts'
import type { ForkBounce, ForkCarryKey, ForkLoginLatches } from '../auth/fork-session-contracts.ts'
import { callerCarrierRejected } from './persona-caller-carrier.ts'
import type { PersonaRoundLease } from './persona-round-lease.ts'
import { siblingMintEscrow } from './persona-sibling-escrow.ts'

/** A shared persona whose broker-wide re-auth reported no replayable refresh: its death is unrecoverable. */
const NO_REFRESH_HANDLER: PersonaReauth = {
  kind: 'static_unrecoverable',
  reason: 'no_refresh_handler',
}

/** Seam event of every request-context soft-200 RPC session-expiry detection (keeper decision attached). */
export const SOFT200_RPC_REAUTH_CHECKED_EVENT = 'broker.soft200_rpc_reauth_checked'

/**
 * What a fork hop presented of the clone's copy of the shared session: all of it (`shared`), a part Chromium would send
 * (`part`), or a credential of its own (`own`). A {@link ForkBounce}: its first login on the fork, on the first hop of the retry of a
 * request the fork had refused to the shared session.
 */
export type ForkRide = 'shared' | 'part' | 'own' | ForkBounce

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
  /** The wire attested that this login generation ended: no page is asked whether it lives. */
  readonly sessionEnded: boolean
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
  /**
   * {@link host} for the question the whole shared flight waits for: under the flight's signal, not one caller's, and on the
   * very session and jar the refused exchange rode.
   */
  readonly flightHost: (flightSignal: AbortSignal) => CustodyHost
  /** The broker-wide re-auth (or the isolated re-mint), bound to the shared flight's signal; `null` when none is wired. */
  readonly refresh: ((flightSignal: AbortSignal) => Promise<PersonaRecoveryOutcome>) | null
  /** This exchange's own cancellation: it detaches this caller from a shared refresh flight, never the flight itself. */
  readonly callerSignal: AbortSignal | undefined
  /** The origin this exchange's persona headers were built for (a joiner of another origin's flight rebuilds its own). */
  readonly initialOrigin: string
  /** The hop's fork (`null`: the live target), and what it presented of the clone's copy of the shared session. */
  readonly forkLogin: {
    readonly latches: ForkLoginLatches
    readonly s0Epoch: ForkCarryKey['s0Epoch']
    readonly rode: ForkRide
  } | null
  /** Drop this exchange's jar copies of `rebuilt`'s cookies: a joiner's stale ones, or a dead rotation of the vault's. */
  readonly clearJar: (rebuilt: Record<string, string> | null) => void
}

/**
 * Always-on persona session sentinel: every persona response feeds the keeper and the shared-session custody, handler
 * or not. On an expiry of a session the account's check page is asked first, inside the flight that whoever needs
 * the answer waits for: while it serves the account, nothing is renewed. Then an isolated session re-mints and a shared one
 * without a run-bound `PersonaReauth` runs the broker-wide re-auth, single-flighted per SESSION;
 * otherwise (static / arena, run-bound ADT, failed refresh) the custody confirms death on the persona's
 * known-good liveness endpoint, then adopts an escrowed credential, re-mints,
 * or publishes ONE `[auth_degraded]`. `null` when no refresh applies, `session_lives` when the check page
 * still serves the account (nobody retries on it).
 */
export async function runPersonaSessionSentinel(
  x: PersonaSessionSentinel,
): Promise<PersonaRecoveryOutcome | null> {
  const { keeper, custody, exchange, signal, host } = x
  const isolated = x.lease !== null
  const { template, handle } = exchange
  const loginKey = keeperLoginKey(x)
  if (!signal.expired) {
    if (!keeper.noteSuccess(loginKey, template))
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
  // The rejection of a caller-set credential, or of a hop sent without the persona's, is never its session's evidence.
  if (callerCarrierRejected(exchange, host)) return null
  custody.rearmDegradedFence(exchange, host)
  // One custody generation for every shared-session recovery path (broker-wide re-auth included).
  const stale = isolated ? null : custody.retryStaleGeneration(exchange, x.personaHeaders, host)
  if (stale) return stale
  const decision = keeper.gate(loginKey, template, trigger)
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
  /** The first step of every recovery: is the session over at all? */
  const unlessItLives =
    (renew: (flightSignal: AbortSignal) => Promise<PersonaRecoveryOutcome>) =>
    async (flightSignal: AbortSignal): Promise<PersonaRecoveryOutcome> =>
      !x.sessionEnded && (await custody.sessionLives(exchange, x.flightHost(flightSignal)))
        ? SESSION_LIVES
        : renew(flightSignal)
  let runReauth = isolated ? undefined : custody.reauthFor(exchange.runKey, handle)
  const refresh = x.refresh
  if (!runReauth && refresh) {
    const mintStartedAt = host.now()
    // The shared heal runs INSIDE the flight: exactly one custody generation per refresh, whoever joins or detaches.
    const renew = async (flightSignal: AbortSignal) => {
      const settled = await refresh(flightSignal)
      const rotated = settled.kind === 'recovered' && settled.credential === 'rotated'
      if (rotated && !isolated) custody.noteRefreshed(exchange, host)
      return settled
    }
    const flight = await sharedRecoveryFlight(x, unlessItLives(renew))
    // This caller's own abort is no session evidence: the shared refresh runs on for the remaining joiners.
    if (flight.kind === 'aborted') return { kind: 'aborted' }
    const result = flight.result
    const ok = result.kind === 'recovered'
    if (ok && isolated && !flight.joined) {
      const origin = requireCanonicalOrigin(x.initialOrigin)
      const escrow = siblingMintEscrow(exchange.persona, origin, result.rebuilt)
      await custody.probeSessionConcurrency(exchange, mintStartedAt, host, escrow)
    }
    if (isolated) custody.isolatedRelogin(exchange, result, host)
    if (ok || isolated) return result
    if (result.kind === 'session_lives') return result
    // The renewal outlived this exchange's wait, or the app let nobody sign in just now: nothing here confirms a death.
    if (result.kind === 'aborted' || result.kind === 'throttled') return result
    if (result.kind === 'unconfigured') runReauth = NO_REFRESH_HANDLER
  }
  if (isolated) return null
  const refreshFailed = !runReauth && x.refresh !== null
  const recover = () =>
    custody.recover(
      ...([exchange, signal.reason, x.personaHeaders, runReauth, refreshFailed] as const),
      ...([x.clearJar, host] as const),
    )
  // The failed refresh has asked already.
  const asked = runReauth === NO_REFRESH_HANDLER || refreshFailed
  const recovery = await sharedRecoveryFlight(x, asked ? recover : unlessItLives(recover))
  if (recovery.kind !== 'settled') return null
  const { result } = recovery
  return result.kind === 'recovered' || result.kind === 'session_lives' ? result : null
}

/** The one result shape of every task on the persona's keeper flight key (broker-wide refresh and custody recover). */
interface SharedRecoveryFlightResult {
  readonly settled: PersonaRecoveryOutcome
  /** The origin the flight leader's persona headers were built for. */
  readonly origin: string
}

/** The keeper key (health + refresh flight) of the login `x` rode: an isolated one is per origin, never cross-joined. */
const keeperLoginKey = (x: PersonaSessionSentinel): string =>
  personaLoginKey(x.exchange.personaKey, x.lease === null ? null : x.initialOrigin)

/**
 * Both shared-session recovery paths single-flight on ONE keeper key, so a caller of either path may join a flight the
 * other started: every task resolves the same {@link SharedRecoveryFlightResult}, and a joiner's recovered outcome is
 * adapted for its own exchange here (jar cleared; another origin's headers rebuilt for its own) on either path. An
 * isolated re-mint flight is keyed per origin, so its joiners always share the leader's origin.
 */
async function sharedRecoveryFlight(
  x: PersonaSessionSentinel,
  run: (flightSignal: AbortSignal) => Promise<PersonaRecoveryOutcome>,
): Promise<KeeperRefreshResult<PersonaRecoveryOutcome>> {
  const flight = await x.keeper.refresh<SharedRecoveryFlightResult>(
    keeperLoginKey(x),
    async flightSignal => ({ settled: await run(flightSignal), origin: x.initialOrigin }),
    x.callerSignal,
  )
  if (flight.kind === 'aborted') return flight
  const { joined, result: shared } = flight
  const settled = shared.settled
  if (!joined || settled.kind !== 'recovered') return { kind: 'settled', result: settled, joined }
  x.clearJar(settled.rebuilt)
  // The leader's headers were built for ITS origin: a shared joiner of another origin rebuilds for its own.
  const own = x.lease === null && shared.origin !== x.initialOrigin
  return { kind: 'settled', result: own ? recoveredWith(null) : settled, joined }
}
