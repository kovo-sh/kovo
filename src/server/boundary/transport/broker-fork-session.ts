/**
 * Persona session sentinel of a lab fork hop (`BrokerHttpRequest.forkDial`): the fork counterpart of
 * `runPersonaSessionSentinel`. A fork is a clone of the target, so its sessions expire, rotate and end on their own; an
 * expiry there says nothing about the live persona session. The recovery therefore only ever replaces the fork's own
 * login (`forkSessionKey`, minted against the fork): no broker-wide re-auth, no liveness probe, no credential escrow, no
 * account fence and no run-wide round lease, each of which reads or writes the live run's custody.
 *
 * What a fork `2xx` teaches is the persona's own principal id: the clone holds the live ids, so the own-principal veto
 * learns it as before.
 */
import type { SessionExpirySignal } from '../auth/session-liveness.ts'
import type { PersonaRecoveryOutcome } from './broker-reauth-recovery.ts'
import { personaLoginKey } from './broker-session-generations.ts'
import type { PersonaSessionSentinel } from './persona-session-sentinel.ts'
import { callerCarrierRejected, vaultCarried } from './persona-caller-carrier.ts'
import { exchangeSessionEnd, sessionExpiryTrigger } from './persona-custody-host.ts'

/** Storage event: a fork's own re-login failed; the exchange is no evidence and the live session is untouched. */
const FORK_RELOGIN_FAILED_EVENT = 'broker.fork_session.relogin_failed'

/** Recover an expired fork login (single-flighted per fork, persona and origin); `null` when no refresh applies. */
export async function runForkSessionSentinel(
  x: PersonaSessionSentinel,
): Promise<PersonaRecoveryOutcome | null> {
  const { keeper, custody, exchange, signal, host } = x
  const loginKey = personaLoginKey(exchange.personaKey, x.initialOrigin)
  if (!signal.expired) {
    keeper.noteSuccess(loginKey, exchange.template)
    if (!x.livenessProbe && vaultCarried(exchange))
      custody.selfPrincipals.observe(exchange, x.response, host)
    return null
  }
  const trigger = forkRefreshTrigger(x, signal)
  if (trigger === null || x.refresh === null || callerCarrierRejected(exchange, host)) return null
  if (!keeper.gate(loginKey, exchange.template, trigger).refresh) return null
  const flight = await keeper.refresh(loginKey, x.refresh, x.callerSignal)
  if (flight.kind === 'aborted') return { kind: 'aborted' }
  const { result, joined } = flight
  if (result.kind === 'recovered' && joined) x.clearJoinedJar(result.rebuilt)
  if (result.kind === 'failed' && result.errorClass !== null)
    host.event(
      FORK_RELOGIN_FAILED_EVENT,
      `Re-login of persona "${exchange.handle}" inside its lab fork failed (${result.errorClass}).`,
      { persona: exchange.handle, template: exchange.template, error: result.errorClass },
    )
  return result
}

function forkRefreshTrigger(x: PersonaSessionSentinel, signal: SessionExpirySignal) {
  if (!x.autoReauth) return null
  return sessionExpiryTrigger(
    signal.reason,
    exchangeSessionEnd({ callerRevocation: x.callerRevocation }),
  )
}
