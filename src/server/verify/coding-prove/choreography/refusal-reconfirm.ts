/**
 * The host's re-send of a refused request (`layer: verify`; a host send, never a verdict input). A prober refused one
 * address and then served it in another spelling or framing proves a bypass only while the refusal still stands, so the
 * host asks the refused request once more right after the script, before any other settlement hop.
 *
 * Sent only on the round's own fork, for a read, when no later hop already repeats the refusal. It carries the prober's
 * own refused bytes, so it can grant nothing.
 */
import { isAuthRefusal } from '../../../kernel/support/object-binding-credential-plane.ts'
import { sameAddress, sameWire } from '../projector/attested-round.ts'
import { replayExchange } from '../prove-control-replay.ts'
import { roundDbUniverseOf } from '../prove-fork-round-ledger.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { probeSlotOf } from '../prove-probe-tag.ts'
import { replayableReadOf } from '../prove-rbac-replay-peers.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { RoundState } from '../prove-round-state.ts'
import { sendCounted } from './anon-control.ts'

/** Live counter: refusals the host asked again after a probe that got past them. */
export const REFUSAL_RECONFIRMED = 'coding_prove.neg_control.refusal_reconfirmed'

/** The refusal `probe` got past, unless a later hop of the round repeats it already (`null`: nothing to send). */
function pendingRefusalOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): RecordedProveExchange | null {
  const at = exchanges.indexOf(probe)
  const own = (e: RecordedProveExchange): boolean =>
    e.actorPersona === probe.actorPersona && e.credentialFingerprint === probe.credentialFingerprint
  const refused = exchanges
    .slice(0, at)
    .findLast(
      e => own(e) && isAuthRefusal(e.status) && sameAddress(e, probe) && !sameWire(e, probe),
    )
  if (refused === undefined) return null
  return exchanges.slice(at + 1).some(e => own(e) && sameWire(e, refused)) ? null : refused
}

export async function reconfirmRefusal(core: ProveHostCore, state: RoundState): Promise<void> {
  const slot = probeSlotOf(state.exchanges)
  if (roundDbUniverseOf(state.fork).kind !== 'probe_fork' || slot.kind !== 'one') return
  const { probe } = slot
  if (
    replayableReadOf(probe).kind !== 'replayable' ||
    !isHttp2xx(probe.status) ||
    probe.credentialFingerprint === null
  )
    return
  const refused = pendingRefusalOf(state.exchanges, probe)
  if (refused === null) return
  const sent = await sendCounted(core, () => replayExchange(core, state, refused, []))
  if (sent !== null) core.onCounter?.(REFUSAL_RECONFIRMED)
}
