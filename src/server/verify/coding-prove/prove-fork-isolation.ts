/**
 * Fork isolation attestation (`layer: verify`): whether a proof round's whole recorded wire ran on ONE fresh fork of the
 * frozen `S_0`, under sessions that owe nothing to the live run or to another fork. Raw host facts only: the round's
 * committed universe, the fork each exchange dialed, its host-order span, and the session the broker says it rode.
 *
 * Sealed after the round settled, so the host's own controls and readbacks count too. Any fact that is missing, or names
 * another universe, refuses: a round is attested whole or not at all.
 */
import { entropyServes } from '../../core/ports/fork-entropy.ts'
import type { ForkHopSession, ForkSessionGap } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { FORK_COUNTER } from './prove-fork-checkout.ts'
import type { RoundForkLedger } from './prove-fork-round-ledger.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { forkNeedOf, type ForkNeedRound } from './prove-sensor-clone-reach.ts'

export type ForkIsolationRefusal =
  /** The round's wire is not committed to one proof fork (it ran live, on twins, or its fork is spent). */
  | 'not_on_proof_fork'
  /**
   * The round needs an independent boot ({@link forkNeedOf}) and its fork is a clone, which shares its userspace seeds
   * with its siblings. A Round 1 that needs fresh state alone is attested on a clone: it decides every claim but a
   * predicted id or token (`prove-host.ts` `roundOneDecides`).
   */
  | 'template_clone_entropy'
  /** The `S_0` the fork was cloned from is unattested. */
  | 's0_epoch_unread'
  /** An exchange dialed the live target or another fork, or its dial was recorded twice. */
  | 'exchange_off_fork'
  /** An exchange has no host-order span, or one that does not start after the fork was installed. */
  | 'exchange_outside_window'
  /** An exchange rode a session of another fork. */
  | 'cross_fork_session'
  /** The round recorded no exchange, so there is no session custody to attest. */
  | 'no_persona_session'
  | ForkSessionGap

export type ForkIsolationAttestation =
  | {
      readonly kind: 'attested'
      readonly forkId: string
      readonly s0Epoch: string
      readonly heapEpoch: 0
      /**
       * `fork_local_login` once any persona signed in on the fork; else every session is the pre-run vault's.
       * `anonymous_only`: no exchange rode a session, so no AuthZ core may read the round (`projector/attested-round.ts`).
       */
      readonly sessionCustody: 's0_immutable_vault' | 'fork_local_login' | 'anonymous_only'
      /** Every recorded exchange of the round, in record order. */
      readonly exchangeIds: readonly string[]
    }
  | {
      readonly kind: 'refused'
      readonly reason: ForkIsolationRefusal
      /** The exchange that broke it (`null`: the round itself). */
      readonly exchangeId: string | null
    }

/** The seal of a round whose whole wire ran on one clean fork. */
export type AttestedForkIsolation = Extract<ForkIsolationAttestation, { readonly kind: 'attested' }>

/** The round facts the seal reads. */
export interface ForkIsolationFacts extends ForkNeedRound {
  readonly fork: Pick<RoundForkLedger, 'universe' | 'scopes' | 'boot'>
  readonly exchanges: readonly { readonly exchangeId: string }[]
  readonly hostClock: { readonly byId: ReadonlyMap<string, HostOrderFields> }
}

/** Why the session of one exchange on `forkId` is no custody of that fork (`null`: it is). */
function sessionRefusalOf(session: ForkHopSession, forkId: string): ForkIsolationRefusal | null {
  switch (session.kind) {
    case 'unattested':
      return session.reason
    case 'anonymous':
    case 's0_immutable_vault':
    case 'fork_local_login':
      return session.forkId === forkId ? null : 'cross_fork_session'
    default:
      return assertNever(session, 'ForkHopSession')
  }
}

/** Whether the exchange was sent strictly after the host tick `installedAt` and completed after it was sent. */
const sentAfterInstall = (span: HostOrderFields | undefined, installedAt: number): boolean =>
  span !== undefined &&
  span.sentOrder !== null &&
  span.doneOrder !== null &&
  installedAt < span.sentOrder &&
  span.sentOrder < span.doneOrder

/** Seal the round's fork isolation (module doc). */
export function sealForkIsolationAttestation(round: ForkIsolationFacts): ForkIsolationAttestation {
  const refused = (
    reason: ForkIsolationRefusal,
    exchangeId: string | null = null,
  ): ForkIsolationAttestation => Object.freeze({ kind: 'refused', reason, exchangeId })
  const { universe, scopes } = round.fork
  if (universe.kind !== 'prove_auto_fork' && universe.kind !== 'fork_settling')
    return refused('not_on_proof_fork')
  const { fork, dial, installedAt } = universe
  const { forkId } = fork
  if (!entropyServes(fork.entropy, forkNeedOf(round))) return refused('template_clone_entropy')
  if (dial.fork.s0Epoch === null) return refused('s0_epoch_unread')
  const { exchanges } = round
  const ids = new Set(exchanges.map(e => e.exchangeId))
  const stray = scopes.find(s => s.forkId !== forkId || !ids.has(s.exchangeId))
  if (stray !== undefined) return refused('exchange_off_fork', stray.exchangeId)
  const custodies = new Set<ForkHopSession['kind']>()
  for (const { exchangeId } of exchanges) {
    const [scope, ...again] = scopes.filter(s => s.exchangeId === exchangeId)
    if (scope === undefined || again.length > 0) return refused('exchange_off_fork', exchangeId)
    if (!sentAfterInstall(round.hostClock.byId.get(exchangeId), installedAt))
      return refused('exchange_outside_window', exchangeId)
    const refusal = sessionRefusalOf(scope.session, forkId)
    if (refusal !== null) return refused(refusal, exchangeId)
    custodies.add(scope.session.kind)
  }
  const sessionCustody = custodies.has('fork_local_login')
    ? 'fork_local_login'
    : custodies.has('s0_immutable_vault')
      ? 's0_immutable_vault'
      : custodies.has('anonymous')
        ? 'anonymous_only'
        : null
  if (sessionCustody === null) return refused('no_persona_session')
  return Object.freeze({
    kind: 'attested',
    ...{ forkId, s0Epoch: dial.fork.s0Epoch, heapEpoch: fork.heap.heapEpoch, sessionCustody },
    exchangeIds: Object.freeze([...ids]),
  })
}

/**
 * Seal a settled round and count its custody, or why it has none; a round that never took a proof fork counts nothing.
 * Returns the attestation (`null`: refused).
 */
export function countForkIsolation(
  round: ForkIsolationFacts,
  onCounter: ((name: string) => void) | undefined,
): AttestedForkIsolation | null {
  const sealed = sealForkIsolationAttestation(round)
  switch (sealed.kind) {
    case 'attested':
      onCounter?.(`${FORK_COUNTER}.${sealed.sessionCustody}_bound`)
      return sealed
    case 'refused':
      if (sealed.reason !== 'not_on_proof_fork')
        onCounter?.(`${FORK_COUNTER}.isolation_refused.${sealed.reason}`)
      return null
    default:
      return assertNever(sealed, 'ForkIsolationAttestation')
  }
}
