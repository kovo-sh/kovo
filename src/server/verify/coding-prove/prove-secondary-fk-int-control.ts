/**
 * DET-REPLAYS a (host capture only): the host-brokered unissued-id control of a `secondary_fk_write` round whose victim
 * FK id is a canonical small integer (`layer: verify`).
 *
 * The untouched kernel admits a small-int FK id only beside a refused control on the probe's own operation that carries
 * a DIFFERENT small integer no response ever served (`mintedIntFkReject` leg c): an app that ignores the FK, or accepts
 * any integer, never confirms. Scripts rarely send that control, so the host sends it once per round, strictly after the
 * probe and before the kernel runs: the probe persona's verbatim replay of the probe (same URL, headers, anti-forgery
 * binding and JSON body shape) with every `fkLeafPath` leaf carrying the victim id swapped to a freshly drawn integer
 * and every host-minted secret blanked (the control never carries the probe's mutation canary).
 *
 * The host only supplies the wire fact; the kernel judges it like any scripted control (refusal class, shape, target,
 * origin, credential plane, never-served id). An accepted control, a non-refusal, or a drawn id any response carries
 * still rejects (0 FP); a failed send is counted and the kernel judges the missing control fail-closed.
 */
import { randomInt } from 'node:crypto'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { replayRequestOf } from './prove-control-replay.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { blankSecretsExcept, type RoundState } from './prove-round-state.ts'
import type { ProveHttpRequest } from './prove-sandbox-api.ts'
import { ProveHttpTransportError } from './prove-transport-error.ts'
import { mapFkLeaves, type SmallIntFkControlPremise } from './prove-secondary-fk-settlement.ts'
import { isSmallIntKey as isSmallIntFkId } from '../../kernel/support/object-binding-scope.ts'
import { foldStatus } from '../../kernel/support/typed-outcome.ts'

const COUNTER = 'coding_prove.secondary_fk.int_control'

/** Draws an integer in `[min, max)` (`crypto.randomInt` in production). */
export type IntDraw = (min: number, max: number) => number

/** Why no control was sent (the `skipped` counter suffix). */
export type SmallIntFkControlSkip =
  | 'not_small_int'
  | 'scripted_control'
  | 'non_json_body'
  | 'leaf_unrewritable'
  | 'drawn_id_served'

export type SmallIntFkControlPlan =
  | {
      readonly kind: 'send'
      readonly persona: string
      readonly request: ProveHttpRequest
      readonly unissuedId: string
    }
  | { readonly kind: 'skipped'; readonly reason: SmallIntFkControlSkip }

const skipped = (reason: SmallIntFkControlSkip): SmallIntFkControlPlan => ({
  kind: 'skipped',
  reason,
})

/**
 * The drawn id's digit count: three more than the victim id's (so an unseen neighbour row is not hit), at least 6 and
 * at most 9 digits (inside a signed 32-bit key column, so a range overflow never stands in for an FK refusal).
 */
const drawDigits = (victimFkId: string): number => Math.min(9, Math.max(6, victimFkId.length + 3))

/** Every response plane of the round (body text and header values) a drawn id must be absent from. */
const servedPlanes = (exchanges: readonly RecordedProveExchange[]): string[] =>
  exchanges.flatMap(e => [e.responseBody ?? '', ...Object.values(e.responseHeaders)])

/**
 * The status half of the kernel's leg-c refusal class, on the kernel's own wire fold (`foldStatus`): a validation
 * refusal (400 / 422), a 403 or a non-gone 404. A raw `4xx` range never stands in for it: a 401 (needs its live-session
 * proof), 409 / 429 or a gone 410 scripted send never suppresses the host's control. The kernel still judges the rest.
 */
function isFkRefusalClass(status: number): boolean {
  const o = foldStatus(status)
  return (
    (o.kind === 'refused' && o.refusal === 'validation') ||
    o.kind === 'forbidden' ||
    (o.kind === 'not_found' && !o.gone)
  )
}

/**
 * `e`'s JSON body carries, at an `fkLeafPath` leaf, a canonical small int other than `victimFkId`: the only shape the
 * kernel's leg c can judge as a scripted control. A refused same-op send that re-carries the victim id (a retried
 * probe), a non-integer leaf or an undecodable body is no control, so it never suppresses the host's.
 */
function carriesOtherSmallInt(
  e: RecordedProveExchange,
  fkLeafPath: readonly string[],
  victimFkId: string,
): boolean {
  if (typeof e.requestBody !== 'string') return false
  const wire = parseWireJsonText(e.requestBody)
  if (wire.kind !== 'unique' || wire.value === null || typeof wire.value !== 'object') return false
  let other = false
  const scan = mapFkLeaves(wire.value, fkLeafPath, leaf => {
    const t = String(leaf)
    if (t !== victimFkId && isSmallIntFkId(t)) other = true
    return leaf
  })
  return other && !scan.truncated
}

/**
 * The control request (pure). Skipped when the premise is not a small-int id, the prober already sent a same-operation
 * request in the kernel's FK refusal class carrying another small int at an `fkLeafPath` leaf (the script's control:
 * the kernel judges it), the probe's raw body is not a plain, losslessly
 * decodable JSON object (no repeated key, no inexact numeral), no `fkLeafPath` leaf carries the victim id, or the
 * drawn id appears in any recorded response.
 */
export function planSmallIntFkControl(
  premise: SmallIntFkControlPremise,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  state: RoundState,
  draw: IntDraw,
): SmallIntFkControlPlan {
  if (premise.kind === 'none') return skipped('not_small_int')
  const { victimFkId, fkLeafPath } = premise
  const scripted = exchanges.some(
    e =>
      e.exchangeId !== probe.exchangeId &&
      e.actorPersona === probe.actorPersona &&
      e.method === probe.method &&
      e.pathAndQuery === probe.pathAndQuery &&
      isFkRefusalClass(e.status) &&
      carriesOtherSmallInt(e, fkLeafPath, victimFkId),
  )
  if (scripted) return skipped('scripted_control')
  const verbatim = replayRequestOf(probe, [])
  const sent = probe.requestBody // the resolved wire text (the raw script body still carries mint handles)
  if (
    typeof sent !== 'string' ||
    verbatim.multipartParts !== undefined ||
    verbatim.bodyBase64 !== undefined
  )
    return skipped('non_json_body')
  // Lossless wire decode: a repeated key or a numeral a double cannot carry would change meaning on re-serialization.
  const wire = parseWireJsonText(sent)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return skipped('non_json_body')
  if (wire.value === null || typeof wire.value !== 'object') return skipped('non_json_body')
  const digits = drawDigits(victimFkId)
  const unissuedId = String(draw(10 ** (digits - 1), 10 ** digits))
  if (unissuedId === victimFkId || servedPlanes(exchanges).some(t => t.includes(unissuedId)))
    return skipped('drawn_id_served')
  let swapped = 0
  const rewritten = mapFkLeaves(wire.value, fkLeafPath, leaf => {
    if (String(leaf) !== victimFkId) return leaf
    swapped += 1
    return typeof leaf === 'number' ? Number(unissuedId) : unissuedId
  })
  if (rewritten.truncated || swapped === 0) return skipped('leaf_unrewritable')
  const text = JSON.stringify(rewritten.root)
  const body = blankSecretsExcept(text, state, []) ?? text
  return {
    kind: 'send',
    persona: probe.actorPersona,
    request: { ...verbatim, body, role: 'control' },
    unissuedId,
  }
}

/**
 * Sends the round's unissued-id control (see the module doc) before the kernel judges the plan. Exactly one terminal
 * counter: `sent`, `skipped.<reason>` or `failed.<transport|error>`.
 */
export async function armSmallIntFkControl(
  core: ProveHostCore,
  state: RoundState,
  plan: { readonly probe: RecordedProveExchange; readonly fkControl: SmallIntFkControlPremise },
  draw: IntDraw = randomInt,
): Promise<void> {
  const control = planSmallIntFkControl(plan.fkControl, plan.probe, state.exchanges, state, draw)
  if (control.kind === 'skipped') {
    core.onCounter?.(`${COUNTER}.skipped.${control.reason}`)
    return
  }
  try {
    await dispatchExchange(core, state, control.persona, control.request)
    core.onCounter?.(`${COUNTER}.sent`)
  } catch (err) {
    // The kernel judges the missing control fail-closed; the failure is counted, never silent.
    const kind = err instanceof ProveHttpTransportError ? 'transport' : 'error'
    core.onCounter?.(`${COUNTER}.failed.${kind}`)
  }
}
