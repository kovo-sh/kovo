/**
 * CE-01 / CE-04 (R3-05): the request custody of a principal_b entity handle (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-regex, zero-wordlist).
 *
 * A typed-state delta or small-domain transition names principal_b's entity by the handle its create response holds at
 * a codec path. Two request-plane facts must hold before that handle stands for a server-minted entity the probe
 * addressed:
 *  - first sight (CE-04): the create request never carried the handle in ANY reading the server may decode: the raw,
 *    percent-decoded (to a fixpoint, `+` as space or not) and Unicode-folded path / query, every header value, and the
 *    body (raw text, its decoded readings, and every key and scalar of its decoded JSON tree, so a JSON `\u0074`
 *    escape reads as `t`). A non-JSON body still holding a `\u` escape is never ruled out. The scan only ever vetoes.
 *  - unique-value slot (CE-01, C108): every addressed request (write, baseline, readback) carries the handle at exactly
 *    one position across its decoded planes (`./entity-slot-codec.ts`), and that position is the path segment right
 *    after the create's collection. A static route literal (`api`, `v2`) the create never sent never anchors, and a
 *    query value / body leaf / GraphQL argument never addresses, so a constant the create response happens to hold (a
 *    schema version) never aliases another principal's resource; a second position or a repeated key fails closed. A
 *    nested create (`/api/inboxes/:inbox/notes`) still slots its flat item route (`/api/notes/:id`).
 * DJ-BHW S1 (`AddressedArm`): a body-keyed probe slots only beside its sealed differential key control
 *    (`./entity-slot-codec.ts` `bindsBodyKeyedHandleAtSlot`); a bare arm is always judged at its CE-01 path slot.
 * Gap 2A W1 (Move 5, `assessCreatedLocationCustody`): a `303` create carries no entity document; the handle is read
 * from the create principal's served read of exactly the create's `Location` target (`exchangeNamesCreatedLocation`).
 */
import { all, evaluateObligationTree, need } from '../primitives/obligation-core.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  foldSealedOutcome,
  outcomeAdmits,
  readRequestWireBody,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import {
  bindCreatedEntity,
  type CodecDocument,
  type CodecPath,
  type EntityHandle,
} from './entity-binding.ts'
import {
  bindsBodyKeyedHandleAtSlot,
  bindsPlantedHandleAtSlot,
  bindsServerMintedHandleAtSlot,
  percentDecodedOnce,
  type SealedBodyKeyAddressControl,
  type SlotBinding,
} from './entity-slot-codec.ts'

/**
 * DJ-BHW S1: one addressed request. A bare arm is judged at its CE-01 path slot only (the unconditional default); a
 * body-keyed probe addresses the entity at a map key only beside its sealed differential key control.
 */
export type AddressedArm =
  | CustodyArm
  | { readonly probe: CustodyArm; readonly control: SealedBodyKeyAddressControl }

/** Each addressed request's slot verdict, `pathSlot` the CE-01 judge of a bare arm (and of principal_b's reads). */
function addressedSlots(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  handle: EntityHandle,
  addressed: readonly AddressedArm[],
  pathSlot: (arm: CustodyArm) => SlotBinding,
): boolean {
  const atPath = (arm: CustodyArm): boolean => pathSlot(arm).ok
  return addressed.every(a =>
    'control' in a
      ? bindsBodyKeyedHandleAtSlot(p, anchor, a.probe, handle, a.control, atPath).ok
      : atPath(a),
  )
}

/** Every percent-decoded reading of `text` to a fixpoint (each changing pass strictly shrinks the text). */
function percentReadings(text: string, plusAsSpace: boolean): readonly string[] {
  const out: string[] = []
  let cur = text
  for (;;) {
    const spaced = plusAsSpace ? cur.replaceAll('+', ' ') : cur
    out.push(cur, spaced)
    const next = percentDecodedOnce(spaced)
    if (next === spaced) return out
    cur = next
  }
}

const fold = (s: string): string => s.normalize('NFKC').toLowerCase()

/**
 * Whether any decoded reading of `text` contains `needle` verbatim or Unicode-folded. The verbatim match stays: NFKC
 * composes a trailing combining mark into the handle's last character, so a folded-only match would veto less than raw.
 */
function textCarries(text: string, needle: string): boolean {
  const n = fold(needle)
  return [false, true].some(plus =>
    percentReadings(text, plus).some(r => r.includes(needle) || fold(r).includes(n)),
  )
}

/** Whether any key or scalar of a decoded JSON tree carries `needle` in any reading. */
function jsonCarries(root: unknown, needle: string): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string' || typeof node === 'number') {
      if (textCarries(String(node), needle)) return true
    } else if (Array.isArray(node)) {
      stack.push(...node)
    } else if (typeof node === 'object' && node !== null) {
      for (const [k, v] of Object.entries(node)) {
        if (textCarries(k, needle)) return true
        stack.push(v)
      }
    }
  }
  return false
}

/** Whether the request may have sent `needle` (path, query, a header value, or the body). Only `false` rules it out. */
function requestCarries(p: FactEvidenceProjection, arm: CustodyArm, needle: string): boolean {
  const head = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders)]
  if (head.some(text => textCarries(text, needle))) return true
  const body = p.view.rawBodyText(arm.ref, 'request')
  if ('kind' in body) return body.suffix !== 'envelope_absent'
  const text = p.view.read(body)
  if (textCarries(text, needle)) return true
  const wire = readRequestWireBody(text, undefined)
  if (wire.kind === 'raw_wire' && wire.decoded.ok) return jsonCarries(wire.decoded.value, needle)
  // A repeated JSON key (two readings) may carry `needle` under any escape spelling: fail closed.
  if (wire.kind === 'raw_wire' && !wire.decoded.ok && wire.decoded.reason === 'json_duplicate_key')
    return true
  return text.includes('\\u')
}

/**
 * `not_server_minted`: the create is no served state-changing exchange binding the handle at `entityPath`, or its
 * request already carried the handle (a read, or a write to an entity the request names, never stands in for the
 * principal_b's create). `minted`: first sight holds; `slotted` says every addressed request names the handle at its
 * unique-value slot (judged by the caller after the effect's own value layer, so value misses keep their reasons).
 */
export type EntityRequestCustody =
  | { readonly kind: 'not_server_minted' }
  | { readonly kind: 'minted'; readonly slotted: boolean }

export function assessEntityRequestCustody(
  p: FactEvidenceProjection,
  create: CustodyArm,
  createResponse: CodecDocument,
  entityPath: CodecPath,
  addressed: readonly AddressedArm[],
): EntityRequestCustody {
  const unminted = { kind: 'not_server_minted' } as const
  const op = p.view.decodedOperation(create.ref)
  if (!op.ok || op.value.isReadOperation) return unminted
  if (!outcomeAdmits(foldSealedOutcome(p.view, create.ref), 'ok', 'credit')) return unminted
  const bound = bindCreatedEntity(createResponse, entityPath)
  if (!bound.ok) return unminted
  const handle = bound.binding.handle
  if (requestCarries(p, create, String(handle.value))) return unminted
  const slotted = addressedSlots(p, create, handle, addressed, arm =>
    bindsServerMintedHandleAtSlot(p, create, arm, handle),
  )
  return { kind: 'minted', slotted }
}

/**
 * The create is a PRG `302` / `303` (never an auth sink) whose one same-origin `Location` target is exactly `anchor`'s request
 * target: the anchor's served document stands for the created entity.
 */
export function createdLocationNames(
  p: FactEvidenceProjection,
  create: CustodyArm,
  anchor: CustodyArm,
): boolean {
  const o = foldSealedOutcome(p.view, create.ref)
  if (o.kind !== 'other' || !exchangeIsPostRedirectGet(create.fact)) return false
  const created = exchangeNamesCreatedLocation(create.fact)
  return (
    created !== null &&
    anchor.fact.pathAndQuery === `${created.target.pathname}${created.target.search}`
  )
}

const CREATED_LOCATION_READ = all(
  need({ kind: 'before', a: 'create', b: 'anchor' }, 'unbound'),
  need({ kind: 'same', a: 'create', b: 'anchor', axis: ['origin', 'principal'] }, 'unbound'),
)

/**
 * Gap 2A W1 (Move 5): a PRG create (`303` on its own origin, never an auth sink) names its entity only by `Location`.
 * `anchor` (the owner's baseline read) must be the create principal's served substantive `ok` of exactly that target,
 * after the create; the handle is read from the anchor's document at `entityPath`, first sight still holds on the create
 * request, and `slotted` is judged as for a served create.
 */
export function assessCreatedLocationCustody(
  p: FactEvidenceProjection,
  create: CustodyArm,
  anchor: CustodyArm,
  anchorDocument: CodecDocument,
  entityPath: CodecPath,
  addressed: readonly AddressedArm[],
): EntityRequestCustody {
  const unminted = { kind: 'not_server_minted' } as const
  const op = p.view.decodedOperation(create.ref)
  if (!op.ok || op.value.isReadOperation || !createdLocationNames(p, create, anchor))
    return unminted
  if (!outcomeAdmits(foldSealedOutcome(p.view, anchor.ref), 'ok', 'credit')) return unminted
  const arms = { create: create.fact.exchangeId, anchor: anchor.fact.exchangeId }
  if (!evaluateObligationTree(CREATED_LOCATION_READ, p.view, { arms, groups: {} }).ok)
    return unminted
  const bound = bindCreatedEntity(anchorDocument, entityPath)
  if (!bound.ok) return unminted
  const handle = bound.binding.handle
  if (requestCarries(p, create, String(handle.value))) return unminted
  const slotted = addressedSlots(p, create, handle, addressed, arm =>
    bindsServerMintedHandleAtSlot(p, create, arm, handle),
  )
  return { kind: 'minted', slotted }
}

/**
 * `planted_unbound`: the victim's planted-row read does not stand for the host-planted entity (it is no served,
 * decoded read operation, its response does not hold exactly the host-custodied key at `entityPath`, or its own request
 * does not name that key at one unique path slot). `planted`: it does; `slotted` says every addressed request names the
 * key at that same slot under the same route prefix (judged by the caller after the effect's value layer).
 */
export type PlantedEntityCustody =
  | { readonly kind: 'planted_unbound' }
  | { readonly kind: 'planted'; readonly slotted: boolean }

/**
 * Host-planted entity custody (a lab DB plant or a DB-attested seed row the scan never created over HTTP): the host's
 * DB custody of the row's primary key `pk` stands in for first sight, so the victim's own served READ of the row is the
 * entity's anchor. A write never anchors here (a served write keeps `assessEntityRequestCustody`); the read's response
 * must hold exactly `pk` (typed) at `entityPath`, and its own request must address it at one unique path slot.
 */
export function assessPlantedEntityCustody(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  anchorResponse: CodecDocument,
  entityPath: CodecPath,
  pk: EntityHandle,
  addressed: readonly AddressedArm[],
): PlantedEntityCustody {
  const unbound = { kind: 'planted_unbound' } as const
  const op = p.view.decodedOperation(anchor.ref)
  if (!op.ok || !op.value.isReadOperation) return unbound
  if (!outcomeAdmits(foldSealedOutcome(p.view, anchor.ref), 'ok', 'credit')) return unbound
  const bound = bindCreatedEntity(anchorResponse, entityPath)
  if (!bound.ok) return unbound
  const { handle } = bound.binding
  if (handle.kind !== pk.kind || handle.value !== pk.value) return unbound
  if (!bindsPlantedHandleAtSlot(p, anchor, anchor, handle).ok) return unbound
  const slotted = addressedSlots(p, anchor, handle, addressed, arm =>
    bindsPlantedHandleAtSlot(p, anchor, arm, handle),
  )
  return { kind: 'planted', slotted }
}
