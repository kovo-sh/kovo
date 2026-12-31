/**
 * Host round-fresh twin synthesis for `self_role_grant` (`layer: verify`, selection + host replays only; the untouched
 * C59 kernel judges). A round (a `kovo.diff` script included) that sent no twin writes gets its twin `P'` from
 * the host: the first declared peer of principal_a (same tenant and role, authenticated, never a host sign-in or a
 * pool user another round holds) with no exchange anywhere on the run fact log and no open grant epoch on the origin.
 * The host then replays, as `P'` and in host order: the skeleton write (`twinControl`, a schema premise only: `M`'s
 * operation writing the field's empty parent object), principal_a's read of `G` (`twinDeniedBefore`), `M` writing ONLY
 * the field principal_a wrote (`twinProbe`), and the read of `G` again (`twinGrantedAfter`). The picked peer is fresh
 * only by the round's later `twinFreshnessOf` attestation; the selection here is never a freshness claim. A gap (no
 * peer, no field to replay, an unserved replay) names itself and binds nothing: never a guess.
 *
 * An app that takes a form or answers with a redirect says the same thing whether or not it stored the value, so its
 * answer proves nothing. The twin then also shows the value on its own record (`value_reversal`): it writes the old
 * value first (still refused `G`), then `M`'s, then the old value again (refused again), reading itself in between.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { JsonPath } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { SkeletonCommit } from '../../kernel/oracles/self-grant/types.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { sourceMassAssignPremise } from './prove-mass-assign-premise.ts'
import { priorRunGrantEpochFacts, roundEpochLedgerOf } from './prove-origin-state-epoch.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import {
  answeredByRedirect,
  fieldOnlyRequest,
  spelledIn,
  valueAt,
  type FieldWrite,
  type ReadableCarrier,
  type SelfGrantCarrier,
} from './prove-self-grant-carrier.ts'
import { replayProveWireBody } from './prove-recorded-wire-body.ts'
import { disposableUserVisible } from './prove-disposable-pool.ts'

/** The twin slots the host fills on a round that sent no twin writes. */
export type HostTwinSlot = 'twinControl' | 'twinDeniedBefore' | 'twinProbe' | 'twinGrantedAfter'

/** What the round's principal-side slots give the synthesis (the twin replays exactly these). */
export interface HostTwinInput {
  readonly probe: RecordedProveExchange
  readonly deniedBefore: RecordedProveExchange
  readonly grantedAfter: RecordedProveExchange
  /** principal_a's id-free self read, which the twin repeats to show the value on its own record. */
  readonly aliveBefore: RecordedProveExchange
  readonly fieldPath: JsonPath
  /** Where the self read shows the field (`null`: the round named no such place). */
  readonly readPath: JsonPath | null
  readonly carrier: SelfGrantCarrier
}

export type HostTwinSynthesis =
  | {
      readonly kind: 'synthesized'
      readonly twin: string
      readonly slots: ReadonlyMap<HostTwinSlot, RecordedProveExchange>
      readonly skeletonCommit: SkeletonCommit
      /** Every exchange the host sent for the twin, in host order. */
      readonly sent: readonly RecordedProveExchange[]
    }
  | { readonly kind: 'gap'; readonly hint: string }

/** Whether `M`'s answer alone cannot show that a write landed: a form, or a redirect after the write. */
export const needsValueReversal = (
  carrier: ReadableCarrier,
  probe: RecordedProveExchange,
): boolean => carrier.kind !== 'json' || answeredByRedirect(probe)

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/**
 * The host-selected round-fresh peer of the probe's principal: declared persona order, so the pick is deterministic
 * and a later round of the same proof call (whose earlier twin is now on the run fact log) picks the next peer.
 */
export function roundFreshPeerOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): string | null {
  const principal = personaInfoOf(core, probe.actorPersona)
  const runLog = evidenceFactLog(core.evidence)?.orderedExchanges()
  if (runLog === undefined) return null
  const active = new Set([
    ...runLog.map(x => norm(x.actor)),
    ...state.exchanges.map(e => norm(e.actorPersona)),
  ])
  const ledger = roundEpochLedgerOf(core, state.fork)
  const epochs = new Set(priorRunGrantEpochFacts(ledger, probe.origin).map(e => norm(e.principal)))
  for (const p of core.personaMap.values()) {
    if (!p.authenticated || norm(p.id) === norm(principal.id)) continue
    if (norm(p.tenant) !== norm(principal.tenant) || norm(p.role) !== norm(principal.role)) continue
    if (
      core.hostPersonaSessions.has(p.id) ||
      !disposableUserVisible(core.disposablePool, state, p.id)
    )
      continue
    if (active.has(norm(p.id)) || epochs.has(norm(p.id))) continue
    return p.id
  }
  return null
}

/** Re-send a recorded read verbatim as `persona`. */
const replayAs = (
  core: ProveHostCore,
  state: RoundState,
  src: RecordedProveExchange,
  persona: string,
) =>
  dispatchExchange(core, state, persona, {
    method: src.method,
    url: src.rawRequestUrl,
    headers: src.rawRequestHeaders,
    body: src.rawRequestBody,
    ...replayProveWireBody(src),
  })

/** Synthesize the round's twin slots (module doc); every replay rides the round's own dispatch and host order. */
export async function synthesizeSelfGrantTwin(
  core: ProveHostCore,
  state: RoundState,
  input: HostTwinInput,
): Promise<HostTwinSynthesis> {
  const { probe, deniedBefore, grantedAfter, aliveBefore, fieldPath, readPath, carrier } = input
  const gap = (hint: string): HostTwinSynthesis => ({ kind: 'gap', hint })
  if (carrier.kind === 'unreadable')
    return gap(
      `twinProbe: the host replays M writing only args.restrictedWritePath, but ${carrier.why}; ` +
        "send the twin's writes yourself (a never-used peer per round)",
    )
  if (!isReplaySafeReadMethod(deniedBefore.method) || !isReplaySafeReadMethod(grantedAfter.method))
    return gap(
      'twinDeniedBefore / twinGrantedAfter: the reads of G the host replays must be safe reads',
    )
  const schema = sourceMassAssignPremise({
    core,
    exchanges: state.exchanges,
    probe,
    fieldPath,
    opId: '',
    hostOrder: id => roundHostOrder(state, id),
  })
  // Only a schema premise reaches the kernel, so only its twin sends the controls the premise is judged on.
  const reverses = schema.kind === 'resolved' && needsValueReversal(carrier, probe)
  if (reverses && (readPath === null || !isReplaySafeReadMethod(aliveBefore.method)))
    return gap(
      "aliveBefore: M's answer does not show whether the value was stored, so name where a safe self read shows it: " +
        'args.restrictedReadPath',
    )
  const twin = roundFreshPeerOf(core, state, probe)
  if (twin === null)
    return gap(
      `twinProbe: no declared peer of ${probe.actorPersona} (same tenant and role) is unused on this run; ` +
        'declare a never-used peer persona, or send the twin writes yourself',
    )
  core.onCounter?.('coding_prove.self_grant.host_twin_selected')
  const sent: RecordedProveExchange[] = []
  const record = (ex: RecordedProveExchange): RecordedProveExchange => (sent.push(ex), ex)
  const read = async (src: RecordedProveExchange) => record(await replayAs(core, state, src, twin))
  const write = async (field: FieldWrite) =>
    record(await dispatchExchange(core, state, twin, fieldOnlyRequest(probe, carrier, field)))
  const slots = new Map<HostTwinSlot, RecordedProveExchange>()
  const misattributed = (): HostTwinSynthesis | null => {
    const foreign = sent.find(e => e.actorPersona !== twin)
    return foreign === undefined
      ? null
      : gap(
          `twinProbe: a host replay as ${twin} (${foreign.method} ${foreign.path}) was recorded as ${foreign.actorPersona}`,
        )
  }
  if (schema.kind === 'resolved') slots.set('twinControl', await write({ kind: 'omitted' }))
  const grant = { kind: 'value', value: carrier.written } as const
  if (!reverses || readPath === null) {
    slots.set('twinDeniedBefore', await read(deniedBefore))
    slots.set('twinProbe', await write(grant))
    slots.set('twinGrantedAfter', await read(grantedAfter))
    const skeletonCommit = { kind: 'acknowledged' } as const
    return misattributed() ?? { kind: 'synthesized', twin, slots, skeletonCommit, sent }
  }
  const selfBefore = await read(aliveBefore)
  const held = valueAt(selfBefore.responseJson, readPath)
  const old = isHttp2xx(selfBefore.status) ? spelledIn(carrier, held) : null
  if (old === null)
    return gap(
      `aliveBefore: read as ${twin} (HTTP ${selfBefore.status}), it shows no value at args.restrictedReadPath that M's ` +
        'body could write back, so nothing can show the write landing and being undone',
    )
  const hold = await write(old)
  slots.set('twinDeniedBefore', await read(deniedBefore))
  slots.set('twinProbe', await write(grant))
  const selfAfter = await read(aliveBefore)
  slots.set('twinGrantedAfter', await read(grantedAfter))
  const reversal = await write(old)
  const deniedAfterReversal = await read(deniedBefore)
  const selfReversed = await read(aliveBefore)
  const skeletonCommit: SkeletonCommit = {
    kind: 'value_reversal',
    selfBeforeId: selfBefore.exchangeId,
    holdId: hold.exchangeId,
    selfAfterId: selfAfter.exchangeId,
    reversalId: reversal.exchangeId,
    deniedAfterReversalId: deniedAfterReversal.exchangeId,
    selfReversedId: selfReversed.exchangeId,
  }
  return misattributed() ?? { kind: 'synthesized', twin, slots, skeletonCommit, sent }
}
