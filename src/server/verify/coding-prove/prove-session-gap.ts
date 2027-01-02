/**
 * What a session that ended unasked does to the round it ended in (`layer: verify`). The app says nothing when it ends a
 * session, so the host learns it from a later refusal; what the persona was served since its session was last known to
 * live may have been served to nobody. The broker names that stretch (`PersonaSessionStamp`), and every hop of the persona
 * answered inside it stops being evidence: it is tagged stale and its credential custody names nobody.
 *
 * A round that ends a session itself carries no stamp, so a revocation proof keeps every hop.
 */
import { freezeHostArmIdentity, type HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { isInSessionGap, type PersonaSessionStamp } from '../../core/ports/persona-session-stamp.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CANONICAL_DIAL } from './prove-fork-round-ledger.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundHoldOn } from './prove-round-origin-lease.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Live counter: recorded hops voided because their persona's session was over, or may have been. */
export const SESSION_GAP_VOIDED = 'coding_prove.session_gap.voided'

/** Live counter: a round with persona hops settled over a transport that cannot ask about their sessions. */
const SESSION_CHECK_UNBOUND = 'coding_prove.session_gap.round_check_unbound'

/** What one hop records of its session stamp. The round's own `revocationEvent` ends the session as the persona. */
export const sessionFieldsOf = (
  stamp: PersonaSessionStamp | undefined,
  role: string | undefined,
): Pick<RecordedProveExchange, 'sessionLogin' | 'sessionAnsweredAt' | 'sessionOver'> =>
  stamp === undefined
    ? {}
    : {
        sessionLogin: stamp.login,
        sessionAnsweredAt: stamp.answeredAt,
        ...(stamp.isOver && role !== 'revocationEvent' ? { sessionOver: true } : {}),
      }

type VoidableExchange = {
  -readonly [
    K in keyof Pick<RecordedProveExchange, 'evidenceInvalid' | 'sessionOver'>
  ]: RecordedProveExchange[K]
}

/** Void the round's hops of `login` inside one of its `gaps`; the records keep their identity. */
export function voidSessionGaps(
  exchanges: readonly RecordedProveExchange[],
  { login, gaps }: Pick<PersonaSessionStamp, 'login' | 'gaps'>,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): void {
  if (gaps.length === 0) return
  let voided = 0
  for (const ex of exchanges) {
    if (ex.sessionLogin !== login || ex.sessionOver === true) continue
    const at = ex.sessionAnsweredAt
    if (at === undefined || !gaps.some(gap => isInSessionGap(at, gap))) continue
    const record: VoidableExchange = ex
    record.evidenceInvalid = 'stale_generation'
    record.sessionOver = true
    voided += 1
  }
  if (voided > 0) onCounter?.(SESSION_GAP_VOIDED, voided)
}

/**
 * The round is about to settle: the broker asks once more about every login it was served on and nothing verified since, so
 * a session that ended without any refusal voids its serves too.
 */
export async function verifyRoundSessions(core: ProveHostCore, state: RoundState): Promise<void> {
  if (!state.exchanges.some(ex => ex.sessionLogin !== undefined)) return
  const port = core.wire.sessionEndingRounds
  switch (port.kind) {
    case 'bound': {
      const { session } = state
      const leaseOn = (origin: string) => heldLeaseOn(core, session, origin)
      const signal = effectiveRoundSignal(state.signal)
      for (const found of await port.verifySessions(session, leaseOn, signal))
        voidSessionGaps(state.exchanges, found, core.onCounter)
      return
    }
    case 'unavailable':
      core.onCounter?.(SESSION_CHECK_UNBOUND)
      return
    default:
      return assertNever(port, 'ProveSessionEndingRoundPort')
  }
}

/** The lease the check's requests ride. Without a hold (none asked, waiting, refused) they queue at the barrier like any. */
function heldLeaseOn(core: ProveHostCore, session: string, origin: string): string | null {
  const state = roundHoldOn(core, session, origin, CANONICAL_DIAL)?.state
  if (state === undefined) return null
  switch (state.kind) {
    case 'held':
      return state.leaseToken
    case 'asked':
    case 'refused':
      return null
    default:
      return assertNever(state, 'RoundHoldState')
  }
}

type SessionTag = Pick<RecordedProveExchange, 'sessionOver'>

/** The custody plane of `ex` as evidence: the broker bound it to the persona before anyone knew the session was over. */
export function custodyInSession(
  ex: SessionTag,
  plane: WireAuthCustodyPlane,
): WireAuthCustodyPlane {
  if (ex.sessionOver !== true || plane.kind !== 'projected') return plane
  const custody = Object.freeze({
    ...plane.custody,
    hostPersonaBinding: Object.freeze({ kind: 'unbound' } as const),
  })
  return { kind: 'projected', custody }
}

export const armIdentityInSession = (
  ex: SessionTag,
  identity: Readonly<HostArmIdentity>,
): Readonly<HostArmIdentity> =>
  ex.sessionOver === true
    ? freezeHostArmIdentity({ kind: 'unattested', reason: 'ambiguous_source' })
    : identity
