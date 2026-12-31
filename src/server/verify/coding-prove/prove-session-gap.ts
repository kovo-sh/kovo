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
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** Live counter: recorded hops voided because their persona's session was over, or may have been. */
export const SESSION_GAP_VOIDED = 'coding_prove.session_gap.voided'

/** What one hop records of its session stamp. The round's own `revocationEvent` ends the session as the persona. */
export const sessionFieldsOf = (
  stamp: PersonaSessionStamp | undefined,
  role: string | undefined,
): Pick<RecordedProveExchange, 'sessionAnsweredAt' | 'sessionOver'> =>
  stamp === undefined
    ? {}
    : {
        sessionAnsweredAt: stamp.answeredAt,
        ...(stamp.isOver && role !== 'revocationEvent' ? { sessionOver: true } : {}),
      }

type VoidableExchange = {
  -readonly [
    K in keyof Pick<RecordedProveExchange, 'evidenceInvalid' | 'sessionOver'>
  ]: RecordedProveExchange[K]
}

/** Void the round's hops of `persona` at `origin` inside `stamp`'s gap; the records keep their identity. */
export function voidSessionGap(
  exchanges: readonly RecordedProveExchange[],
  { persona, origin }: { readonly persona: string; readonly origin: string },
  stamp: PersonaSessionStamp | undefined,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): void {
  const gap = stamp?.gap ?? null
  if (gap === null) return
  let voided = 0
  for (const ex of exchanges) {
    if (ex.actorPersona !== persona || ex.origin !== origin || ex.sessionOver === true) continue
    if (ex.sessionAnsweredAt === undefined || !isInSessionGap(ex.sessionAnsweredAt, gap)) continue
    const record: VoidableExchange = ex
    record.evidenceInvalid = 'stale_generation'
    record.sessionOver = true
    voided += 1
  }
  if (voided > 0) onCounter?.(SESSION_GAP_VOIDED, voided)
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
