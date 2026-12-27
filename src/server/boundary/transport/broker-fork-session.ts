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
import { lostInClone, noteForkLogin, type CloneLineage } from '../auth/fork-session-contracts.ts'
import type { PersonaRecoveryOutcome } from './broker-reauth-recovery.ts'
import { personaLoginKey } from './broker-session-generations.ts'
import type { PersonaSessionSentinel } from './persona-session-sentinel.ts'
import { callerCarrierRejected, vaultCarried } from './persona-caller-carrier.ts'
import { exchangeSessionEnd, sessionExpiryTrigger } from './persona-custody-host.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  ForkHopSession,
  ForkSessionGap,
  RuntimeForkDial,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import type { ExchangeHopState } from './broker-exchange-hop-custody.ts'
import type { BrokerOptions } from './broker.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

/** Storage event: a fork's own re-login failed; the exchange is no evidence and the live session is untouched. */
const FORK_RELOGIN_FAILED_EVENT = 'broker.fork_session.relogin_failed'

/** Storage event and counter: the run's other forks of this `S_0` sign the persona in before its first hop. */
export const FORK_LOGIN_LATCHED_EVENT = 'broker.persona_auth.fork_epoch_login_latched'

/** Storage event and counter: two clones of one VM template drew the same session id for two personas. */
const SIBLING_COLLISION_EVENT = 'broker.fork_sessions.same_template_collision_exempted'

export function noteSiblingCloneCollision(storage: BrokerOptions['storage'], runId: string): void {
  storage?.event(
    runId === 'default' ? null : runId,
    SIBLING_COLLISION_EVENT,
    'Two clones of one VM template drew the same session credential: each login keeps its own.',
    {},
  )
}

/**
 * The VM clone a fork hop's credential was drawn on. `null`: the fork booted on its own, or the hop rides a credential
 * no login of that clone drew, which its siblings' shared seed cannot explain.
 */
export const cloneDrawnOn = (
  { forkDial }: Pick<BrokerHttpRequest, 'forkDial'>,
  { credentialSource }: Pick<ExchangeHopState['effectivePersona'], 'credentialSource'>,
): CloneLineage | null =>
  forkDial !== undefined && forkDial.templateId !== null && credentialSource === 'fork_local_login'
    ? forkDial
    : null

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
  if (result.kind === 'recovered' && joined) x.clearJar(result.rebuilt)
  noteBounceOutcome(x, signal, result)
  if (result.kind === 'failed' && result.errorClass !== null)
    host.event(
      FORK_RELOGIN_FAILED_EVENT,
      `Re-login of persona "${exchange.handle}" inside its lab fork failed (${result.errorClass}).`,
      { persona: exchange.handle, template: exchange.template, error: result.errorClass },
    )
  return result
}

/** Teach the fork's siblings what its settled re-login says about the clone (`forkRefreshTrigger` admitted the hop). */
function noteBounceOutcome(
  x: PersonaSessionSentinel,
  signal: SessionExpirySignal,
  result: PersonaRecoveryOutcome,
): void {
  const { exchange, forkLogin, host } = x
  if (result.kind === 'aborted') return
  const healed = result.kind === 'recovered'
  const error = result.kind === 'failed' ? result.errorClass : null
  noteForkLogin({ healed, latched: false, status: exchange.status, error })
  if (!healed || forkLogin === null || !forkLogin.rodeShared) return
  if (x.callerRevocation || !lostInClone(signal)) return
  const { latches, s0Epoch } = forkLogin
  if (latches.latch({ runId: exchange.runKey, s0Epoch, personaHandle: exchange.handle }))
    host.event(
      FORK_LOGIN_LATCHED_EVENT,
      `Forks of this target drop the session of persona "${exchange.handle}": siblings sign in first.`,
      { persona: exchange.handle, status: exchange.status, reason: signal.reason },
    )
}

function forkRefreshTrigger(x: PersonaSessionSentinel, signal: SessionExpirySignal) {
  if (!x.autoReauth) return null
  return sessionExpiryTrigger(
    signal.reason,
    exchangeSessionEnd({ callerRevocation: x.callerRevocation }),
  )
}

/** Why the cookies one hop sends are not all its fork's own (`null`: they are, or they are vault cookies). */
export function forkCookieGapOf(
  req: Pick<BrokerHttpRequest, 'hostCookieSlotSwap'>,
  { binding, eligibleJarEntries }: NonNullable<ExchangeHopState['hopCookieLineage']>,
): ForkSessionGap | null {
  if (req.hostCookieSlotSwap !== undefined) return 'caller_credential'
  const inherited = binding.jarCookieNames.some(name =>
    (eligibleJarEntries.get(name) ?? []).some(entry => entry.liveSeeded),
  )
  return inherited ? 'live_jar_cookie' : null
}

/** The session an exchange on `dial` rode, every redirect hop included. A gap outranks the credential's own custody. */
export function forkHopSessionOf(
  { forkId }: Pick<RuntimeForkDial, 'forkId'>,
  s: Pick<
    ExchangeHopState,
    | 'effectivePersona'
    | 'forkCookieGap'
    | 'initialOrigin'
    | 'personaHandle'
    | 'url'
    | 'wireCredentialProvenance'
  >,
): ForkHopSession {
  const gap = (reason: ForkSessionGap): ForkHopSession => ({ kind: 'unattested', reason })
  const { authMutated, callerAuthHeaderNames } = s.wireCredentialProvenance
  if (s.url.origin !== s.initialOrigin) return gap('cross_origin_hop')
  if (authMutated || callerAuthHeaderNames.length > 0) return gap('caller_credential')
  if (s.forkCookieGap !== null) return gap(s.forkCookieGap)
  const { personaHeaders, credentialSource } = s.effectivePersona
  if (!s.personaHandle || personaHeaders === undefined) return { kind: 'anonymous', forkId }
  switch (credentialSource) {
    case 'live':
      return gap('live_credential')
    case 's0_immutable_vault':
    case 'fork_local_login':
      return { kind: credentialSource, forkId, personaHandle: s.personaHandle }
    default:
      return assertNever(credentialSource, 'BrokerCredentialSource')
  }
}
