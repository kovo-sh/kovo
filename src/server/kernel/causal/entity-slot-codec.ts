/**
 * C108 W0 K2: the unique-value-position address slot of a server-minted entity handle (`layer: kernel` k2; pure, sync,
 * zero-I/O, zero-regex, zero-wordlist).
 *
 * An addressed request (write, baseline, readback) names principal_b's entity only when the handle's value occurs at
 * exactly ONE position across the request's decoded address planes. The planes are the kernel's one object-addressing
 * grammar (`support/object-address.ts` `extractRequestAddressSurface`): path segments, query and form values, JSON body
 * leaves and address-header values, with every plane it cannot read exactly an explicit gap (a repeated query / form /
 * JSON / header key is `duplicate_key`; a malformed escape, invalid JSON, inexact numeral or a walk past the registered
 * JSON ceilings is `unreadable_plane`; an unmodeled media type or request target is `unmodeled_envelope`). On a GraphQL
 * request every other slot is also read through the one spec GraphQL parser (`core/graphql/lexer.ts`, bounded by
 * `GRAPHQL_DOCUMENT_PARSE_BUDGETS`): an inline argument literal equal to the handle is an `rpc_arg` position, any other
 * token equal to it, a literal under an argument path the document binds twice, or an unparseable slot still carrying
 * it is a collision. A query / form / JSON key equal to the handle is a collision too. Two positions leave the
 * server's reading undetermined: `slot_ambiguous_or_duplicate_key`.
 *
 * Only the path plane ever addresses, anchored to the create request target, never to a verb or key vocabulary (CE-01):
 * the slot is the segment right after the create's collection (its last path segment), every earlier segment a create
 * route literal in create order, and the segment must equal the handle verbatim (the grammar folds case). That segment
 * is structurally the address; a query value, body leaf, header value or GraphQL argument on the collection endpoint
 * is not (a sibling key may address another entity while a response constant such as a schema version fills the
 * handle's position), so those planes only ever collide. A request with the create's own operation key is a re-create
 * into the collection and never addresses the created entity. First sight (the create request never carried the
 * handle) is the caller's veto.
 * DJ-BHW S1 (`bindsBodyKeyedHandleAtSlot`): a body-keyed write (`items[<h>][qty]`, `{"items":{"<h>":{..}}}`) names
 * the entity by a map KEY read through the isolated key planes (`decodeKeyAddressSlots`), and only beside a sealed
 * differential key control (`SealedBodyKeyAddressControl`); without one CE-01 stays the unconditional default.
 */
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { assessDecodedValue } from '../evidence-view/types.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { sameKeyCarrier, uniqueKeySlot } from '../support/key-address-planes.ts'
import {
  decodeKeyAddressSlots,
  foldRequestHeaders,
  type AddressCarrier,
  type AddressPlaneGap,
  type AddressRequest,
  type KeyAddressCarrier,
} from '../support/object-address-planes.ts'
import { extractRequestAddressSurface, requestPathSegments } from '../support/object-address.ts'
import { isObservedOperation } from '../support/observed-operation.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import {
  bindCreatedEntity,
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityHandle,
} from './entity-binding.ts'
import { codecDocumentOf } from './sealed-owner-read.ts'

/** Where the handle sits in one addressed request (only an anchored `path_segment` ever addresses). */
export type UniqueValueSlot =
  | { readonly kind: 'path_segment'; readonly index: number }
  | { readonly kind: 'plane_slot'; readonly carrier: Exclude<AddressCarrier, { plane: 'path' }> }
  | { readonly kind: 'rpc_arg'; readonly keyPath: readonly string[] }

type SlotRefusal = 'slot_unbound' | 'slot_ambiguous_or_duplicate_key' | 'slot_request_undecoded'

export type SlotBinding =
  | { readonly ok: true; readonly slot: Extract<UniqueValueSlot, { kind: 'path_segment' }> }
  | {
      readonly ok: true
      readonly carrier: KeyAddressCarrier
      readonly custody: 'differential_key_control'
    }
  | {
      readonly ok: false
      readonly reason:
        | SlotRefusal
        | 'body_address_control_unwitnessed'
        | 'body_address_carrier_mismatch'
    }

/** One occurrence of the handle: a slot position, or a collision that can never address (`null`). */
interface Occurrence {
  readonly slot: UniqueValueSlot | null
}

const refuse = (reason: Extract<SlotBinding, { ok: false }>['reason']): SlotBinding => ({
  ok: false,
  reason,
})

/** A plane the shared grammar cannot read exactly: a repeated key hides a reading, anything else never decoded. */
const GAP_REFUSAL: Readonly<Record<AddressPlaneGap, SlotRefusal>> = {
  duplicate_key: 'slot_ambiguous_or_duplicate_key',
  unreadable_plane: 'slot_request_undecoded',
  unmodeled_envelope: 'slot_request_undecoded',
}

/**
 * The index of the item segment of `segments` under the create request target: the segment right after the create's
 * collection, every earlier segment a create route literal in create order (`null`: no such segment, the collection
 * endpoint itself included, or a create target with a malformed escape).
 */
function itemSegmentIndex(createPathAndQuery: string, segments: readonly string[]): number | null {
  const literals = requestPathSegments(createPathAndQuery)
  const collection = literals?.at(-1)
  if (literals === null || collection === undefined) return null
  let from = 0
  for (const [k, segment] of segments.entries()) {
    if (segment === collection) return k + 1 < segments.length ? k + 1 : null
    const at = literals.indexOf(segment, from)
    if (at < 0) return null
    from = at + 1
  }
  return null
}

/**
 * GraphQL occurrences of the folded handle `key` in one folded slot read as an executable document through the shared
 * parser. A slot that never parses is a collision only when it carries the key; in a parsed document every token equal
 * to the key is an occurrence: an `rpc_arg` for an inline literal whose argument path the document binds once, a
 * collision otherwise (a repeated argument path, an enum / name token, a variable default).
 */
function graphqlOccurrences(folded: string, key: string): readonly Occurrence[] {
  const doc = parseGraphqlExecutableDocument(folded, null)
  if (!doc.ok) return folded.includes(key) ? [{ slot: null }] : []
  const spanAt = new Map(doc.literalSpans.map(s => [s.start, s] as const))
  const bound = new Map<string, number>()
  for (const s of doc.literalSpans) {
    const path = JSON.stringify(s.keyPath)
    bound.set(path, (bound.get(path) ?? 0) + 1)
  }
  return doc.tokens.flatMap((t): Occurrence[] => {
    if (t.kind === 'punct' || t.value.toLowerCase() !== key) return []
    const span = spanAt.get(t.start)
    const unique = span !== undefined && bound.get(JSON.stringify(span.keyPath)) === 1
    return [{ slot: unique ? { kind: 'rpc_arg', keyPath: span.keyPath } : null }]
  })
}

const LOSSY_BODY = Object.freeze({ kind: 'pre_parsed_lossy' } as const)

/** `arm`'s request as host custody sealed it: the shared address-plane input (a lossy or cut body never decodes). */
function custodyAddressRequest(p: FactEvidenceProjection, arm: CustodyArm): AddressRequest {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  const body = !('kind' in raw)
    ? p.view.read(raw)
    : raw.suffix === 'envelope_absent'
      ? null
      : LOSSY_BODY
  return {
    method: arm.fact.method,
    target: arm.fact.pathAndQuery,
    headers: foldRequestHeaders(arm.fact.requestHeaders),
    attestedAuthHeaders: arm.fact.attestedAuthHeaders,
    body,
  }
}

/** Every occurrence of the folded handle `key` across the decoded address planes (see the module header). */
function surfaceOccurrences(
  slots: readonly { readonly carrier: AddressCarrier; readonly folded: string }[],
  incidental: readonly string[],
  key: string,
  graphql: boolean,
): readonly Occurrence[] {
  const out: Occurrence[] = []
  for (const { carrier, folded } of slots) {
    if (folded === key)
      out.push({
        slot:
          carrier.plane === 'path'
            ? { kind: 'path_segment', index: carrier.index }
            : { kind: 'plane_slot', carrier },
      })
    else if (graphql && carrier.plane !== 'path') out.push(...graphqlOccurrences(folded, key))
  }
  for (const text of incidental) if (text === key) out.push({ slot: null })
  return out
}

/**
 * Whether `arm` addresses a host-planted entity's primary key `entity` at exactly one position across its decoded
 * address planes, a path segment at the SAME index under the SAME route prefix as principal_b's own planted-row read
 * `anchor` (which itself names it at one unique path slot). No create collection exists for a planted row, so the
 * anchor read's own route is the only address grammar; a query / body / header / GraphQL position never addresses.
 */
export function bindsPlantedHandleAtSlot(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  arm: CustodyArm,
  entity: EntityHandle,
): SlotBinding {
  const handle = String(entity.value)
  const folded = handle.toLowerCase()
  const op = assessDecodedValue(p.view.decodedOperation(arm.ref))
  if (op.kind === 'contradicted') return refuse('slot_ambiguous_or_duplicate_key')
  if (op.kind === 'unobserved') return refuse('slot_request_undecoded')
  if (
    anchor.fact.exchangeId !== arm.fact.exchangeId &&
    'kind' in p.view.bind(anchor.ref, arm.ref, ['origin'], { baseline: null })
  )
    return refuse('slot_unbound')
  const surface = extractRequestAddressSurface(custodyAddressRequest(p, arm))
  if (surface.kind === 'undecidable') return refuse(GAP_REFUSAL[surface.gap])
  const graphql = op.value.transport === 'graphql'
  const found = surfaceOccurrences(surface.slots, surface.incidental, folded, graphql)
  if (found.length === 0) return refuse('slot_unbound')
  if (found.length > 1) return refuse('slot_ambiguous_or_duplicate_key')
  const slot = found[0]!.slot
  if (slot === null) return refuse('slot_ambiguous_or_duplicate_key')
  if (slot.kind !== 'path_segment') return refuse('slot_unbound')
  const segments = requestPathSegments(arm.fact.pathAndQuery)
  const route = requestPathSegments(anchor.fact.pathAndQuery)
  if (segments === null || route === null) return refuse('slot_request_undecoded')
  const at = route.indexOf(handle)
  const prefixed = at >= 0 && route.slice(0, at).every((s, k) => segments[k] === s)
  const uniqueInRoute = route.filter(s => s.toLowerCase() === folded).length === 1
  return prefixed && slot.index === at && uniqueInRoute && segments[at] === handle
    ? { ok: true, slot }
    : refuse('slot_unbound')
}

/**
 * Whether `arm` addresses the server-minted `handle` the `create` response holds at exactly one position, its anchored
 * item path segment.
 * `slot_request_undecoded`: the request's operation (or a plane) never decoded from raw wire custody.
 */
export function bindsServerMintedHandleAtSlot(
  p: FactEvidenceProjection,
  create: CustodyArm,
  arm: CustodyArm,
  entity: EntityHandle,
): SlotBinding {
  const handle = String(entity.value)
  const op = assessDecodedValue(p.view.decodedOperation(arm.ref))
  if (op.kind === 'contradicted') return refuse('slot_ambiguous_or_duplicate_key')
  if (op.kind === 'unobserved') return refuse('slot_request_undecoded')
  const createOp = p.view.decodedOperation(create.ref)
  if (!createOp.ok) return refuse('slot_request_undecoded')
  if (createOp.value.operationKey === op.value.operationKey) return refuse('slot_unbound')
  const surface = extractRequestAddressSurface(custodyAddressRequest(p, arm))
  if (surface.kind === 'undecidable') return refuse(GAP_REFUSAL[surface.gap])
  const graphql = op.value.transport === 'graphql'
  const found = surfaceOccurrences(surface.slots, surface.incidental, handle.toLowerCase(), graphql)
  if (found.length === 0) return refuse('slot_unbound')
  if (found.length > 1) return refuse('slot_ambiguous_or_duplicate_key')
  const slot = found[0]!.slot
  if (slot === null) return refuse('slot_ambiguous_or_duplicate_key')
  // CE-01: a query / form / body / header / rpc position is never the address, however unique (a response constant).
  if (slot.kind !== 'path_segment') return refuse('slot_unbound')
  const segments = requestPathSegments(arm.fact.pathAndQuery)
  if (segments === null) return refuse('slot_request_undecoded')
  const item = itemSegmentIndex(create.fact.pathAndQuery, segments)
  return item === slot.index && segments[item] === handle
    ? { ok: true, slot }
    : refuse('slot_unbound')
}

/**
 * DJ-BHW S1: the sealed wire control that a map KEY (never a value) addresses principal_b's entity in a body-keyed
 * write. Every field is a host-sealed arm or a decoded document: zero host-claimed booleans. The acting principal sent
 * the probe's exact request with its OWN entity's handle swapped in for principal_b's (`actorWrite`, before the probe);
 * its own entity moved at `fieldPath` across that write while principal_b's entity held still.
 */
export interface SealedBodyKeyAddressControl {
  readonly carrier: KeyAddressCarrier
  readonly actorHandle: EntityHandle
  /** The served exchange binding `actorHandle`: a create (its response) or an anchor read (its document). */
  readonly actorCreateOrAnchor: CustodyArm
  readonly actorCreateResponse: CodecDocument
  readonly actorEntityPath: CodecPath
  readonly actorBaseline: CustodyArm
  readonly actorWrite: CustodyArm
  readonly actorReadback: CustodyArm
  readonly principalBBaseline: CustodyArm
  readonly principalBReadback: CustodyArm
  readonly fieldPath: CodecPath
}

/** `arm`'s request body exactly as sealed (`null`: absent, lossy or cut). */
function wholeRequestBody(p: FactEvidenceProjection, arm: CustodyArm): string | null {
  const raw = p.view.rawBodyText(arm.ref, 'request')
  return 'kind' in raw ? null : p.view.read(raw)
}

const sameLeaf = (a: CodecLeaf, b: CodecLeaf): boolean =>
  a.kind === 'null' ? b.kind === 'null' : b.kind === a.kind && b.value === a.value

/** The served read's leaf at `path` (`null`: no served substantive read, or no positional leaf there). */
function servedLeafAt(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  path: CodecPath,
): CodecLeaf | null {
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation) return null
  if (!outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit')) return null
  const read = readCodecPath(codecDocumentOf(p, arm), path)
  return read.ok ? read.leaf : null
}

/** `a` and `b` decode as one observed operation, bound through {@link bindEvidence} (undecoded: `false`). */
function sameOperation(p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean {
  const [x, y] = [p.view.decodedOperation(a.ref), p.view.decodedOperation(b.ref)]
  return (
    x.ok &&
    y.ok &&
    bindEvidence([{ dimension: 'operation', claim: x.value, citation: y.value }]).bound
  )
}

/** Two decoded requests are observed, distinct operations: {@link bindEvidence} refuses them and their keys differ. */
const distinctOperations = (a: DecodedRequest, b: DecodedRequest): boolean =>
  isObservedOperation(a) &&
  isObservedOperation(b) &&
  !bindEvidence([{ dimension: 'operation', claim: a, citation: b }]).bound &&
  a.operationKey !== b.operationKey

/** `a` and `b` read one target (one bound operation, method and request target), host-ordered `a` first. */
const samePairedRead = (p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean =>
  sameOperation(p, a, b) &&
  a.fact.method === b.fact.method &&
  a.fact.pathAndQuery === b.fact.pathAndQuery &&
  p.view.order(a.ref, b.ref) === 'before'

const samePrincipal = (p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean =>
  a.fact.exchangeId !== b.fact.exchangeId &&
  !('kind' in p.view.bind(a.ref, b.ref, ['origin', 'principal'], { baseline: null }))

/** The carrier of the ONE key slot spelling `handle` in `arm`'s request, or its refusal (no value plane may carry it). */
function keySlotAt(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  handle: string,
): SlotBinding | KeyAddressCarrier {
  const op = assessDecodedValue(p.view.decodedOperation(arm.ref))
  if (op.kind === 'contradicted') return refuse('slot_ambiguous_or_duplicate_key')
  if (op.kind === 'unobserved') return refuse('slot_request_undecoded')
  const req = custodyAddressRequest(p, arm)
  const surface = extractRequestAddressSurface(req)
  if (surface.kind === 'undecidable') return refuse(GAP_REFUSAL[surface.gap])
  const graphql = op.value.transport === 'graphql'
  const key = handle.toLowerCase()
  if (surfaceOccurrences(surface.slots, surface.incidental, key, graphql).length > 0)
    return refuse('slot_ambiguous_or_duplicate_key')
  const plane = decodeKeyAddressSlots(req)
  if (plane.gap !== null) return refuse(GAP_REFUSAL[plane.gap])
  const match = uniqueKeySlot(plane, handle)
  if (match.kind === 'ambiguous') return refuse('slot_ambiguous_or_duplicate_key')
  return match.kind === 'slot' ? match.slot.carrier : refuse('slot_unbound')
}

/**
 * Whether the sealed control witnesses that the key alone chose the written entity: the actor's own handle (bound by
 * its served create / anchor at `actorEntityPath`, distinct from principal_b's even case-folded) sits in `actorWrite`
 * at the same carrier; `actorWrite` is the probe's request line and raw body with every spelling of principal_b's
 * handle swapped for the actor's (the probe never spells the actor's), served, by the probe's own principal, before
 * the probe; the actor's paired reads (addressing the actor's entity) moved at
 * `fieldPath` across it while principal_b's paired reads (addressing principal_b's entity, by principal_b) held it
 * codec-equal, every read pair bracketing `actorWrite` and settled before the probe.
 */
function controlWitnessed(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  probe: CustodyArm,
  entity: EntityHandle,
  c: SealedBodyKeyAddressControl,
  addressesEntity: (arm: CustodyArm) => boolean,
): SlotBinding | null {
  const unwitnessed = refuse('body_address_control_unwitnessed')
  const [mine, theirs] = [String(c.actorHandle.value), String(entity.value)]
  if (mine.toLowerCase() === theirs.toLowerCase()) return unwitnessed
  // The actor write's own slot refusal keeps its reason; only a decoded slot at another carrier is a mismatch.
  const writeSlot = keySlotAt(p, c.actorWrite, mine)
  if (!('plane' in writeSlot)) return writeSlot
  if (!sameKeyCarrier(writeSlot, c.carrier)) return refuse('body_address_carrier_mismatch')
  const { actorCreateOrAnchor: origin } = c
  const bound = [c.actorCreateResponse, codecDocumentOf(p, origin)].every(doc => {
    const b = bindCreatedEntity(doc, c.actorEntityPath)
    return (
      b.ok &&
      b.binding.handle.kind === c.actorHandle.kind &&
      b.binding.handle.value === c.actorHandle.value
    )
  })
  if (!bound || !outcomeAdmits(foldSealedOutcome(p.view, origin.ref), 'ok', 'credit'))
    return unwitnessed
  const originOp = p.view.decodedOperation(origin.ref)
  if (!originOp.ok) return unwitnessed
  const addressesMine = (arm: CustodyArm): boolean =>
    (originOp.value.isReadOperation
      ? bindsPlantedHandleAtSlot(p, origin, arm, c.actorHandle)
      : bindsServerMintedHandleAtSlot(p, origin, arm, c.actorHandle)
    ).ok
  const [probeBody, writeBody] = [wholeRequestBody(p, probe), wholeRequestBody(p, c.actorWrite)]
  if (probeBody === null || writeBody === null || probeBody.includes(mine)) return unwitnessed
  // Exact occurrence parity: the swap moved every raw spelling of principal_b's handle one-for-one (no escaped or
  // partial spelling of either handle rides beside it), and the probe spells principal_b's at least once.
  const spellings = probeBody.split(theirs).length
  if (spellings < 2 || writeBody.split(mine).length !== spellings) return unwitnessed
  const swapped = probeBody.replaceAll(theirs, mine)
  const lineMatches =
    sameOperation(p, c.actorWrite, probe) &&
    c.actorWrite.fact.method === probe.fact.method &&
    c.actorWrite.fact.pathAndQuery === probe.fact.pathAndQuery &&
    writeBody === swapped &&
    writeBody !== probeBody
  const served = outcomeAdmits(foldSealedOutcome(p.view, c.actorWrite.ref), 'ok', 'credit')
  const before = (a: CustodyArm, b: CustodyArm): boolean => p.view.order(a.ref, b.ref) === 'before'
  const ordered =
    before(origin, c.actorWrite) &&
    before(c.actorWrite, probe) &&
    [c.actorBaseline, c.principalBBaseline].every(r => before(r, c.actorWrite)) &&
    [c.actorReadback, c.principalBReadback].every(r => before(c.actorWrite, r) && before(r, probe))
  const reads =
    samePairedRead(p, c.actorBaseline, c.actorReadback) &&
    samePairedRead(p, c.principalBBaseline, c.principalBReadback) &&
    c.actorBaseline.fact.pathAndQuery !== c.principalBBaseline.fact.pathAndQuery &&
    [c.actorBaseline, c.actorReadback].every(
      r => addressesMine(r) && samePrincipal(p, c.actorWrite, r),
    ) &&
    [c.principalBBaseline, c.principalBReadback].every(
      r => addressesEntity(r) && samePrincipal(p, anchor, r),
    )
  if (!lineMatches || !served || !ordered || !reads || !samePrincipal(p, probe, c.actorWrite))
    return unwitnessed
  const [a0, a1, b0, b1] = [
    c.actorBaseline,
    c.actorReadback,
    c.principalBBaseline,
    c.principalBReadback,
  ].map(r => servedLeafAt(p, r, c.fieldPath))
  const moved = a0 && a1 && !sameLeaf(a0, a1)
  const held = b0 && b1 && sameLeaf(b0, b1)
  return moved && held ? null : unwitnessed
}

/**
 * DJ-BHW F1 (control window quiescence): whether any state-changing exchange other than `actorWrite` that may be the
 * actor's (bound to `actorWrite`'s origin and principal, or with either binding unobserved) is not strictly before
 * `actorBaseline` or strictly after `actorReadback` in host order: inside, overlapping or unplaced against that window.
 * Such a write, not `actorWrite`, may have moved the actor's entity, so the control never witnesses the key alone.
 */
export function hasInterveningActorWriteInControlWindow(
  p: FactEvidenceProjection,
  control: SealedBodyKeyAddressControl,
): boolean {
  const window = { open: control.actorBaseline.ref, close: control.actorReadback.ref }
  const write = control.actorWrite
  for (const fact of p.facts) {
    if (fact.exchangeId === write.fact.exchangeId || !isStateChangingMethod(fact.method)) continue
    const arm = p.arm(fact)
    if (arm === null) return true
    const placed = p.view.placeIn(arm.ref, window)
    if (placed === 'before' || placed === 'after') continue
    const bound = p.view.bind(write.ref, arm.ref, ['origin', 'principal'], { baseline: null })
    if (!('kind' in bound) || bound.fact.kind === 'unobserved') return true
  }
  return false
}

/**
 * DJ-BHW S1: whether the body-keyed `probe` addresses principal_b's `entity` (bound by `anchor`: its served create, or
 * its planted-row read) at ONE map-key slot, witnessed by the sealed differential key `control`. No value plane may
 * carry the handle; the key must spell it verbatim (a case-fold alias is `slot_unbound`) at exactly one position across
 * the query and body key planes, at `control.carrier` (`body_address_carrier_mismatch`), and the control must witness
 * that the key alone chose the written entity (`body_address_control_unwitnessed`). `addressesEntity` judges that a
 * principal_b read names the entity at its CE-01 path slot. Without a control, a body key never addresses (CE-01).
 */
export function bindsBodyKeyedHandleAtSlot(
  p: FactEvidenceProjection,
  anchor: CustodyArm,
  probe: CustodyArm,
  entity: EntityHandle,
  control: SealedBodyKeyAddressControl,
  addressesEntity: (arm: CustodyArm) => boolean,
): SlotBinding {
  const anchorOp = p.view.decodedOperation(anchor.ref)
  const probeOp = p.view.decodedOperation(probe.ref)
  if (anchorOp.ok && probeOp.ok && !distinctOperations(anchorOp.value, probeOp.value))
    return refuse('slot_unbound')
  const carrier = keySlotAt(p, probe, String(entity.value))
  if (!('plane' in carrier)) return carrier
  if (!sameKeyCarrier(carrier, control.carrier)) return refuse('body_address_carrier_mismatch')
  if (hasInterveningActorWriteInControlWindow(p, control))
    return refuse('body_address_control_unwitnessed')
  return (
    controlWitnessed(p, anchor, probe, entity, control, addressesEntity) ?? {
      ok: true,
      carrier,
      custody: 'differential_key_control',
    }
  )
}

const isHexCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)

/** One run of `%XX` escapes as UTF-8; an invalid run decodes its ASCII escapes only (the rest stay raw). */
function decodeEscapeRun(run: string): string {
  try {
    return decodeURIComponent(run)
  } catch (err) {
    if (!(err instanceof URIError)) throw err
  }
  let out = ''
  for (let i = 0; i < run.length; i += 3) {
    const byte = Number.parseInt(run.slice(i + 1, i + 3), 16)
    out += byte < 0x80 ? String.fromCharCode(byte) : run.slice(i, i + 3)
  }
  return out
}

/** One lenient percent-decoding pass: every `%XX` run decoded, a malformed `%` kept literally. */
export function percentDecodedOnce(text: string): string {
  let out = ''
  let i = 0
  while (i < text.length) {
    let j = i
    while (
      text[j] === '%' &&
      isHexCode(text.charCodeAt(j + 1)) &&
      isHexCode(text.charCodeAt(j + 2))
    )
      j += 3
    if (j === i) {
      out += text[i]
      i += 1
    } else {
      out += decodeEscapeRun(text.slice(i, j))
      i = j
    }
  }
  return out
}
