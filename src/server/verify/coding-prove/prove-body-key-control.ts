/**
 * DJ-BHW F2b: the host's ID-cited body-key differential control (`layer: verify`; pure, sync, zero-I/O, zero-regex,
 * zero-wordlist). A body-keyed probe (`children[<principal_b>][price]=137`, `{"records":{"<principal_b>":{..}}}`)
 * names principal_b's entity only at a map KEY; the kernel addresses it there only beside a sealed control witnessing
 * that the key alone chose the written entity. This module only PICKS the recorded exchanges that may witness it, on
 * the run's host order (prior-run exchanges, then the round's), and cites them by exchange id:
 *  - `actorWrite`: the actor's served write on the probe's exact method and request target whose raw body is the
 *    probe's with every spelling of principal_b's handle swapped for ONE other key at the probe's carrier;
 *  - `actorCreateOrAnchor`: the actor's earliest served exchange before it whose response binds that key at one
 *    codec position and whose own request never named it (first sight);
 *  - the actor's and principal_b's paired reads (latest before `actorWrite`, earliest after it) of a request path
 *    naming each one's handle, by each one's own persona.
 * Every cited arm sits strictly before principal_b's anchor (`anchorSeq`, F2c P1-A): a control run after the anchor
 * shares principal_b's grant window (the kernel's `grant_window_write` / `effect_entity_regranted` veto it), so it is
 * never cited (`body_address_control_missing`).
 * Every bar (served outcomes, operation parity, host order, the moved / held leaves at `fieldPath`, control-window
 * quiescence, the grant windows) is the kernel's judgement over its ONE sealed projection; never a host boolean.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { CitedBodyKeyAddressControl } from '../../kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { CodecDocument, CodecPath, EntityHandle } from '../../kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { sameKeyCarrier } from '../../kernel/support/key-address-planes.ts'
import { requestPathSegments } from '../../kernel/support/object-address.ts'
import {
  decodeKeyAddressSlots,
  type KeyAddressCarrier,
} from '../../kernel/support/object-address-planes.ts'
import {
  addressedHandlesOf,
  addressRequestOf,
  handleReadings,
  type AddressedRequest,
} from './prove-addressed-handles.ts'
import { deriveEntityPath } from './prove-causal-codec-paths.ts'
import { rawDocOf } from './prove-causal-seed-anchor.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

export interface BodyKeyControlInputs {
  /** The probe's ONE key slot naming principal_b's entity. */
  readonly carrier: KeyAddressCarrier
  readonly principalBHandle: EntityHandle
  /** The field the actor's paired reads must move across `actorWrite` (principal_b's held). */
  readonly fieldPath: CodecPath
  /** principal_b's anchor `seq` on the `exchanges` axis: every cited control arm precedes it. */
  readonly anchorSeq: number
  readonly probe: RecordedProveExchange
  /** Every recorded exchange of the sealed run in host order: the prior-run exchanges, then the round's. */
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly ownerPersona: string
}

export type BodyKeyAddressControlMiss =
  | 'body_address_control_missing'
  | 'body_address_control_ambiguous'

export type BodyKeyControlResult =
  | { readonly ok: true; readonly control: CitedBodyKeyAddressControl }
  | { readonly ok: false; readonly reason: BodyKeyAddressControlMiss }

const missing = { ok: false, reason: 'body_address_control_missing' } as const
const ambiguous = { ok: false, reason: 'body_address_control_ambiguous' } as const

/** The request planes of a raw run fact, as the host's ONE handle extractor reads them. */
const requestOf = (x: RawFactExchangeInput): AddressedRequest => ({
  method: x.method,
  pathAndQuery: x.pathAndQuery ?? '',
  requestHeaders: x.requestHeaders ?? {},
  requestBody: x.requestBody ?? undefined,
})

const served = (x: RawFactExchangeInput): boolean =>
  typeof x.status === 'number' && isHttp2xx(x.status)

/** The key `x` sends at `carrier` (`null`: an unreadable key plane, or no slot there). */
function keyAt(req: AddressedRequest, carrier: KeyAddressCarrier): string | null {
  const plane = decodeKeyAddressSlots(addressRequestOf(req))
  if (plane.gap !== null) return null
  const at = plane.slots.filter(s => sameKeyCarrier(s.carrier, carrier))
  return at.length === 1 ? at[0]!.exact : null
}

/** A served bodiless read by `persona` whose decoded request path names `handle` at a segment. */
const readsHandle = (x: RawFactExchangeInput, persona: string, handle: string): boolean =>
  x.actorPersona === persona &&
  served(x) &&
  isBodilessReadMethod(x.method.toUpperCase()) &&
  (requestPathSegments(x.pathAndQuery) ?? []).includes(handle)

/** The latest read of `handle` before `at` and the earliest same-target read after it, before `until`. */
function pairedReads(
  ledger: readonly RawFactExchangeInput[],
  persona: string,
  handle: string,
  at: number,
  until: number,
): readonly [RawFactExchangeInput, RawFactExchangeInput] | null {
  const baseline = ledger.slice(0, at).findLast(x => readsHandle(x, persona, handle))
  if (baseline === undefined) return null
  const readback = ledger
    .slice(at + 1, until)
    .find(x => readsHandle(x, persona, handle) && x.pathAndQuery === baseline.pathAndQuery)
  return readback === undefined ? null : [baseline, readback]
}

/** The actor's earliest served first-sight exchange before `at` binding `mine` at ONE position the reads also hold. */
function actorOriginOf(
  ledger: readonly RawFactExchangeInput[],
  actor: string,
  mine: string,
  at: number,
  reads: readonly CodecDocument[],
) {
  for (const x of ledger.slice(0, at)) {
    if (x.actorPersona !== actor || !served(x)) continue
    const sent = addressedHandlesOf(requestOf(x))
    if (sent === 'request_undecodable' || sent.some(h => String(h.handle.value) === mine)) continue
    const doc = rawDocOf(x)
    if (doc === null) continue
    const bound = handleReadings(mine).flatMap(handle => {
      const r = deriveEntityPath(doc, handle, reads)
      return r.ok ? [{ handle, entityPath: r.entityPath }] : []
    })
    if (bound.length === 1) return { exchangeId: x.exchangeId, ...bound[0]! }
  }
  return null
}

/** The picker's inputs: every cited arm is judged on them; `fieldPath` only rides into the cited control. */
type ControlPick = Omit<BodyKeyControlInputs, 'fieldPath'>

type PickResult =
  | { readonly ok: true; readonly control: Omit<CitedBodyKeyAddressControl, 'fieldPath'> }
  | Extract<BodyKeyControlResult, { readonly ok: false }>

/**
 * Picks the ID-cited CONTROL_FIRST differential control of a body-keyed probe from the recorded run (module doc), or
 * names the miss: `body_address_control_missing` (no swapped-key actor write, origin or bracketing read pair before the
 * anchor) or `body_address_control_ambiguous` (two distinct swapped-key actor writes: never a host pick between them).
 */
function pickBodyKeyControl(input: ControlPick): PickResult {
  const { carrier, principalBHandle, anchorSeq, probe, exchanges, ownerPersona } = input
  const actor = probe.actorPersona
  const at = exchanges.findIndex(x => x.exchangeId === probe.exchangeId)
  const theirs = String(principalBHandle.value)
  const probeBody = probe.requestBody ?? ''
  if (at < 0 || probeBody === '' || keyAt(probe, carrier) !== theirs) return missing
  // P1-A: the control window ends strictly before principal_b's anchor (the probe follows it).
  const ledger = exchanges.slice(0, at).filter(x => x.seq < anchorSeq)
  const until = ledger.length
  const writes = ledger.flatMap((x, i) => {
    if (x.actorPersona !== actor || !served(x)) return []
    if (x.method.toUpperCase() !== probe.method.toUpperCase()) return []
    if (x.pathAndQuery !== probe.pathAndQuery) return []
    const mine = keyAt(requestOf(x), carrier)
    if (mine === null || mine.toLowerCase() === theirs.toLowerCase()) return []
    return x.requestBody === probeBody.replaceAll(theirs, mine) ? [{ x, at: i, mine }] : []
  })
  if (new Set(writes.map(w => w.x.requestBody)).size > 1) return ambiguous
  const write = writes.at(-1)
  if (write === undefined) return missing
  const actorReads = pairedReads(ledger, actor, write.mine, write.at, until)
  const ownerReads = pairedReads(ledger, ownerPersona, theirs, write.at, until)
  if (actorReads === null || ownerReads === null) return missing
  const readDocs = actorReads.flatMap(r => rawDocOf(r) ?? [])
  const origin = actorOriginOf(ledger, actor, write.mine, write.at, readDocs)
  if (origin === null) return missing
  return {
    ok: true,
    control: {
      carrier,
      actorHandle: origin.handle,
      actorCreateOrAnchor: origin.exchangeId,
      actorEntityPath: origin.entityPath,
      actorBaseline: actorReads[0].exchangeId,
      actorWrite: write.x.exchangeId,
      actorReadback: actorReads[1].exchangeId,
      principalBBaseline: ownerReads[0].exchangeId,
      principalBReadback: ownerReads[1].exchangeId,
    },
  }
}

/** The cited differential key control of a body-keyed probe ({@link pickBodyKeyControl}), or its named miss. */
export function buildBodyKeyAddressControl(input: BodyKeyControlInputs): BodyKeyControlResult {
  const picked = pickBodyKeyControl(input)
  return picked.ok
    ? { ok: true, control: { ...picked.control, fieldPath: input.fieldPath } }
    : picked
}

/**
 * F2c P0-B: whether the run holds a citable pre-anchor key control, judged before any field is derived (the
 * settlement asks this before it sends a live arm, so a body-keyed probe with none settles on its DB row diff first).
 */
export function bodyKeyAddressControlCitable(input: ControlPick): boolean {
  return pickBodyKeyControl(input).ok
}
