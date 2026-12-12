/**
 * Always-on persona session sentinel (split out of `persona-auth-custody.ts`): every persona-bound response feeds the
 * session keeper and the run's {@link PersonaAuthCustody}; an expiry runs the session's recovery. An isolated session
 * feeds only the account-level custody (caller-relative own principal ids, authenticated mark) and, when its re-login
 * fails on a previously authenticated account, degrades and fences the account (`persona_degraded`).
 */
import type { PersonaSessionKeeper, SessionExpirySignal } from '../auth/session-liveness.ts'
import type {
  CustodyExchange,
  CustodyRecovery,
  PersonaAuthCustody,
  PersonaReauth,
} from './persona-auth-custody.ts'
import { type CustodyHost, sessionExpiryTrigger } from './persona-custody-host.ts'
import { callerCarrierRejected } from './persona-caller-carrier.ts'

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
  /** Isolated (re-minted) session: no shared custody beyond own-principal ids + the account's degraded fence. */
  readonly isolated: boolean
  readonly pathname: string
  /** False for `disableAutoReauth` requests and retries / probes that already re-authed. */
  readonly autoReauth: boolean
  /** A custody liveness probe never feeds the custody it is confirming. */
  readonly livenessProbe: boolean
  readonly response: {
    readonly headers: Record<string, string>
    readonly body: string
    readonly mediaType: string
  }
  readonly personaHeaders: Record<string, string> | undefined
  readonly host: CustodyHost
  /** The broker-wide re-auth (or the isolated re-mint); `null` when none is wired. */
  readonly refresh: (() => Promise<CustodyRecovery>) | null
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
): Promise<CustodyRecovery | null> {
  const { keeper, custody, exchange, signal, host } = x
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
    if (x.isolated) custody.observeIsolated(exchange, x.response, host)
    else custody.observe(exchange, x.response, host)
    return null
  }
  const trigger = x.autoReauth ? sessionExpiryTrigger(signal.reason, x.pathname) : null
  // An expected 401 (auth mutation, `disableAutoReauth`, post-reauth retry) is no session evidence: no re-fence.
  if (trigger === null) return null
  // A caller-set credential override's rejection is that credential's evidence, never the persona session's.
  if (callerCarrierRejected(exchange, host)) return null
  custody.rearmDegradedFence(exchange, host)
  // One custody generation for every shared-session recovery path (broker-wide re-auth included).
  const stale = x.isolated ? null : custody.retryStaleGeneration(exchange, x.personaHeaders, host)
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
  let runReauth = x.isolated ? undefined : custody.reauthFor(exchange.runKey, handle)
  if (!runReauth && x.refresh) {
    const mintStartedAt = host.now()
    const { result, joined } = await keeper.refresh(personaKey, x.refresh)
    if (joined && result.ok) x.clearJoinedJar(result.rebuilt ?? null)
    if (result.ok && !x.isolated) custody.noteRefreshed(exchange, host)
    if (result.ok && x.isolated && !joined)
      await custody.probeSessionConcurrency(exchange, mintStartedAt, host, null)
    if (x.isolated) custody.isolatedRelogin(exchange, result.ok, host)
    if (result.ok || x.isolated) return result
    if (result.unconfigured) runReauth = NO_REFRESH_HANDLER
  }
  if (x.isolated) return null
  const refreshFailed = !runReauth && x.refresh !== null
  const { result } = await keeper.refresh(personaKey, () =>
    custody.recover(exchange, x.personaHeaders, runReauth, refreshFailed, host),
  )
  return result.ok ? result : null
}
