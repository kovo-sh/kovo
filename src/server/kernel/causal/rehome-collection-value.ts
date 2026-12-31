/**
 * Canary-less custody W1c: the rehome / seizure / collection-removal value layer of a small-domain transition
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). The `404` existence judge lives in
 * `./transition-value.ts` (`judgeExistenceTransition`), a dependent child's in `./linked-existence.ts`.
 *
 * `./state-transition-stage.ts` runs the shared custody bar (strict host order, the owner's re-read, write-quiet
 * windows, anonymous and third-tenant denials of the probe's own request) and then `judgeRehomeMove` on the sealed
 * arms a `rehome` target cites. No key name or flag value is ever read: every verdict rests on wire outcomes, host
 * order, principals and server-minted handles.
 *  - `rehome_attach` (D-1): the owner's entity, read whole before and after the probe, now holds at `containerPath` the
 *    handle of a container the prober's own principal had the server mint before the probe; before the probe it held
 *    another value. The handle is the prober's alone (`exclusiveHandleMiss`): the probe's own request names it, no 2xx
 *    response off the prober's principal and not surely after the probe may show it (per-tenant collision: the owner's
 *    own same-numbered container), and a decimal handle also needs `C_unissued`: the prober's same request naming a
 *    never-issued integer in the handle's place was refused (400 / 403 / non-gone 404 / 422), so the endpoint resolves
 *    the reference rather than storing any integer.
 *  - `rehome_seizure` (D-2): the prober's read of the entity is wire-denied before the probe and served (bound) after
 *    it, while the owner's same read is wire-denied (`403` / `404`) after it. `ownerCredentialHonoured`: on the same
 *    principal and request plane, after that denial and write-quiet since it, the owner is served its own older twin
 *    entity on the twin request line (`twinLine`). A `401`, a revoked session or a dead credential never seizes.
 *  - `collection_removal`: the owner's two whole reads of one collection listing (the identical request line, so one
 *    page) differ by exactly the entity (strict subset, at least one survivor: no wipe, no page slide), the entity
 *    itself is still served to the owner, and (2T-1 wire refutation of a shared or public collection) the prober's own
 *    read of that listing is wire-denied before the probe, as is every other prober read of the listing's path that
 *    may show a member. A board the prober may read is a board it may share.
 *    Effect-to-probe binding: the probe's own request is the removal, a bodyless RFC 9110 `DELETE` of exactly the
 *    listing's path plus the entity's handle (`removesMember`); a probe expressing no removal never owns the drop (an
 *    owner's own read, e.g. opening an unread item, can drop it from a view).
 *  - `collection_birth` (a removal's dual): the probe mints a first-sight child that joins the owner's listing exactly
 *    (`before === reRead`, `after === before + child`, shaped like a member) in a write-quiet, broker-quiesced window;
 *    the probe names the owner's parent at its JSON FK, its unissued-FK twin is refused, every listing read addresses
 *    the parent at its item path slot (no unrelated aggregate stands in for it), the prober's listing read is denied
 *    and no pre-probe prober exchange served under the parent's path (`underParent`) may show the collection's members,
 *    and the third tenant is neither the prober nor the owner (else `2t_shared_workspace_ambiguous`).
 * The move ADT and its arm helpers live in the import-free leaf `./rehome-move.ts`, so the sealer and
 * `./transition-value.ts` name it without closing a file cycle through this module's sealed-read imports.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import type {
  ObligationArmUnsealed,
  ObligationCauseByLeaf,
  ObligationResult,
  SameAxis,
} from '../primitives/obligation-types.ts'
import { HTTP_NOT_MODIFIED } from '../evidence-view/wire-completeness.ts'
import { boundedContains } from '../support/bounded-contains.ts'
import { requestPathSegments } from '../support/object-address.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  readRequestWireBody,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import type { SmallDomainOwnerRead } from './transition-value.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecPath,
  type EntityBinding,
  type EntityHandle,
} from './entity-binding.ts'
import { assessEntityRequestCustody } from './entity-request-custody.ts'
import { bindsServerMintedHandleAtSlot, percentDecodedOnce } from './entity-slot-codec.ts'
import type { SmallDomainTransitionEffect } from './evaluator-helpers.ts'
import { isCreditedForbidden } from './policy-toggle.ts'
import { codecDocumentOf, ownerRead, sealedRequestBody } from './sealed-owner-read.ts'
import type { RehomeMove, RehomeMoveKind } from './rehome-move.ts'

function assertNeverMove(m: never): never {
  throw new TypeError(`unknown rehome move ${JSON.stringify(m)}`)
}

const OWNER = ['origin', 'principal'] as const
const SAME_READ = ['origin', 'object', 'operation', 'principal', 'requestPlane'] as const
const SAME_OBJECT = ['origin', 'object', 'operation'] as const
const IS_OTHER = { kind: 'neg_control', dimension: 'principal' } as const

/** Arms: `create` = the entity, `write` = the probe, `container` = the prober's container create. */
const ATTACH_CUSTODY = all(
  need({ kind: 'before', a: 'container', b: 'write' }, 'attach_container_after_probe'),
  need({ kind: 'same', a: 'write', b: 'container', axis: OWNER }, 'attach_container_not_probers'),
  need({ ...IS_OTHER, a: 'create', ctrl: 'container' }, 'attach_container_owner_minted'),
  need({ kind: 'whole', a: 'readback' }, 'attach_readback_not_whole'),
)

/**
 * Arms: `readback` = the owner's read after the probe, `proberBefore` / `proberAfter` = the prober's reads of the
 * entity, `twinCreate` / `twinAfter` = the owner's older twin and its read after the owner's denial.
 */
const SEIZURE_CUSTODY = all(
  need({ kind: 'before', a: 'proberBefore', b: 'write' }, 'seizure_prober_read_after_probe'),
  need({ kind: 'before', a: 'write', b: 'proberAfter' }, 'seizure_prober_after_precedes_probe'),
  need({ kind: 'before', a: 'twinCreate', b: 'create' }, 'seizure_twin_not_older'),
  need({ kind: 'before', a: 'readback', b: 'twinAfter' }, 'seizure_twin_read_precedes_denial'),
  need({ kind: 'same', a: 'write', b: 'proberBefore', axis: OWNER }, 'seizure_reader_not_prober'),
  need(
    { kind: 'same', a: 'proberBefore', b: 'proberAfter', axis: SAME_READ },
    'seizure_read_unbound',
  ),
  need(
    { kind: 'same', a: 'readback', b: 'proberAfter', axis: SAME_OBJECT },
    'seizure_read_unbound',
  ),
  need({ kind: 'same', a: 'create', b: 'twinCreate', axis: OWNER }, 'seizure_twin_not_owner'),
  need(
    { kind: 'same', a: 'readback', b: 'twinAfter', axis: [...OWNER, 'requestPlane'] },
    'owner_credential_not_honoured',
  ),
  need({ kind: 'whole', a: 'proberAfter' }, 'seizure_prober_read_not_whole'),
  need({ kind: 'whole', a: 'twinAfter' }, 'seizure_twin_read_not_whole'),
  quiet('readback', 'twinAfter', 'otherWrites', 'seizure_twin_window_intruded'),
)

/** Arms: `listingBefore` / `listingAfter` = the owner's listing reads, `proberListing` = the prober's same read. */
const REMOVAL_CUSTODY = all(
  need({ kind: 'before', a: 'create', b: 'listingBefore' }, 'removal_listing_precedes_create'),
  need({ kind: 'before', a: 'listingBefore', b: 'write' }, 'removal_listing_after_probe'),
  need({ kind: 'before', a: 'write', b: 'listingAfter' }, 'removal_listing_precedes_probe'),
  need({ kind: 'before', a: 'proberListing', b: 'write' }, 'removal_prober_listing_after_probe'),
  need({ kind: 'same', a: 'create', b: 'listingBefore', axis: OWNER }, 'removal_listing_not_owner'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'listingAfter', axis: SAME_READ },
    'removal_listing_unbound',
  ),
  need({ kind: 'same', a: 'write', b: 'proberListing', axis: OWNER }, 'removal_reader_not_prober'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'proberListing', axis: SAME_OBJECT },
    'removal_prober_listing_unbound',
  ),
  need({ kind: 'whole', a: 'listingBefore' }, 'removal_listing_not_whole'),
  need({ kind: 'whole', a: 'listingAfter' }, 'removal_listing_not_whole'),
  need({ kind: 'whole', a: 'readback' }, 'removal_readback_not_whole'),
  quiet('listingBefore', 'listingAfter', 'otherWrites', 'removal_window_intruded'),
)

/** Arms: the owner's three listing reads, the prober's listing read, and the prober's unissued-FK control. */
const BIRTH_CUSTODY = all(
  need({ kind: 'before', a: 'create', b: 'listingBefore' }, 'birth_listing_precedes_create'),
  need({ kind: 'before', a: 'listingBefore', b: 'listingReRead' }, 'birth_listing_out_of_order'),
  need({ kind: 'before', a: 'listingReRead', b: 'write' }, 'birth_listing_out_of_order'),
  need({ kind: 'before', a: 'write', b: 'listingAfter' }, 'birth_listing_out_of_order'),
  need({ kind: 'before', a: 'proberListing', b: 'write' }, 'birth_prober_listing_after_probe'),
  need({ kind: 'same', a: 'create', b: 'listingBefore', axis: OWNER }, 'birth_listing_not_owner'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'listingReRead', axis: SAME_READ },
    'birth_listing_unbound',
  ),
  need(
    { kind: 'same', a: 'listingBefore', b: 'listingAfter', axis: SAME_READ },
    'birth_listing_unbound',
  ),
  need({ kind: 'same', a: 'write', b: 'proberListing', axis: OWNER }, 'birth_reader_not_prober'),
  need(
    { kind: 'same', a: 'listingBefore', b: 'proberListing', axis: SAME_OBJECT },
    'birth_prober_listing_unbound',
  ),
  need({ kind: 'same', a: 'write', b: 'unissued', axis: OWNER }, 'birth_fk_unissued_unrefused'),
  need({ kind: 'whole', a: 'listingBefore' }, 'birth_listing_not_whole'),
  need({ kind: 'whole', a: 'listingReRead' }, 'birth_listing_not_whole'),
  need({ kind: 'whole', a: 'listingAfter' }, 'birth_listing_not_whole'),
  quiet('listingBefore', 'listingAfter', 'otherWrites', 'birth_window_intruded'),
)

type CodeOf<T> = Extract<ObligationResult<T>, { ok: false }>['code']
type RehomeCustodyCode =
  | CodeOf<typeof ATTACH_CUSTODY>
  | CodeOf<typeof SEIZURE_CUSTODY>
  | CodeOf<typeof REMOVAL_CUSTODY>
  | CodeOf<typeof BIRTH_CUSTODY>

export type RehomeReject =
  | RehomeCustodyCode
  | 'rehome_entity_unbound'
  | 'before_entity_unbound'
  | 'stability_drift'
  | 'attach_container_not_server_minted'
  | ExclusivityReject
  | 'attach_container_unread'
  | 'attach_before_holds_container'
  | 'attach_after_unbound'
  | 'seizure_owner_unauthenticated'
  | 'seizure_owner_not_denied'
  | 'seizure_prober_held_before'
  | 'seizure_prober_not_served'
  | 'seizure_twin_not_server_minted'
  | 'seizure_twin_not_distinct'
  | 'seizure_twin_read_unbound'
  | 'owner_credential_not_honoured'
  | 'collection_shared_with_prober'
  | 'removal_probe_unbound'
  | 'removal_members_unread'
  | 'removal_entity_not_member'
  | 'removal_not_exact'
  | 'removal_no_survivor'
  | 'removal_entity_not_intact'
  | '2t_shared_workspace_ambiguous'
  | 'birth_child_not_fresh'
  | 'birth_members_unread'
  | 'birth_member_preexisting'
  | 'birth_member_missing'
  | 'birth_not_exact'
  | 'birth_shape_mismatch'
  | 'birth_fk_unbound'
  | 'birth_listing_parent_unbound'
  | 'birth_parent_not_intact'

export type RehomeResult =
  | { readonly ok: true; readonly target: 'rehome'; readonly move: RehomeMoveKind }
  | { readonly ok: false; readonly reject: RehomeReject }

type RehomeMiss = Extract<RehomeResult, { readonly ok: false }>
const no = (reject: RehomeReject): RehomeMiss => ({ ok: false, reject })

/** The leaf names the handle (a JSON number or a string reading of the same identifier). */
export function namesHandle(doc: CodecDocument, path: CodecPath, h: EntityHandle): boolean {
  const at = readCodecPath(doc, path)
  return (
    at.ok &&
    (at.leaf.kind === 'string' || at.leaf.kind === 'number') &&
    String(at.leaf.value) === String(h.value)
  )
}

/** A served owner read that binds `entity` (its document, else `null`). */
export function boundDocument(
  read: SmallDomainOwnerRead,
  entity: EntityBinding,
): CodecDocument | null {
  return read.kind === 'served' && entityBoundAt(entity, read.document).ok ? read.document : null
}

/** A wire-credited `403`, or a wire-credited `404` (a `401` or a redirect never denies). */
export function wireDenied(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  return (
    isCreditedForbidden(p, arm) ||
    outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'not_found', 'credit')
  )
}

/**
 * `twin`'s request line is `target`'s: the same method and query, and the same path but for each segment that is
 * `target`'s handle `from`, which reads `to` in `twin` (exact text on the raw wire: any other encoding fails closed).
 */
export function twinLine(
  target: CustodyArm,
  twin: CustodyArm,
  from: EntityHandle,
  to: EntityHandle,
): boolean {
  const [a, b] = [target.fact, twin.fact]
  if (a.method.trim().toUpperCase() !== b.method.trim().toUpperCase()) return false
  const [pathA = '', ...queryA] = a.pathAndQuery.split('?')
  const [pathB = '', ...queryB] = b.pathAndQuery.split('?')
  if (queryA.join('?') !== queryB.join('?')) return false
  const [segsA, segsB] = [pathA.split('/'), pathB.split('/')]
  const [x, y] = [String(from.value), String(to.value)]
  return (
    segsA.length === segsB.length &&
    segsA.every((seg, i) => (seg === x ? segsB[i] === y : segsB[i] === seg))
  )
}

type ExclusivityReject =
  | 'attach_probe_unbound'
  | 'attach_container_collision'
  | 'attach_container_unissued_unrefused'

/**
 * Whose handle a minted create stands for. `probe_reference` (the attach container): the handle must be the prober's
 * alone (`exclusiveHandleMiss`). `owner_own` (the seizure twin): read only on the owner's own credential plane, so no
 * exclusivity leg applies.
 */
type Issuance =
  | { readonly kind: 'probe_reference'; readonly probe: CustodyArm }
  | { readonly kind: 'owner_own' }

type Minted =
  | { readonly kind: 'minted'; readonly binding: EntityBinding }
  /** An `addressed` read does not name the handle at its slot. */
  | { readonly kind: 'unslotted' }
  | { readonly kind: 'not_minted' }
  | { readonly kind: 'not_exclusive'; readonly reject: ExclusivityReject }

/** Every char a decimal digit: a per-tenant sequence value two tenants may both hold. */
function allDigits(s: string): boolean {
  if (s.length === 0) return false
  for (const c of s) if (c < '0' || c > '9') return false
  return true
}

/** The handle's typed JSON scalar spellings (a string id may sit in a body as a number, and back). */
function handleScalars(h: EntityHandle): readonly (string | number)[] {
  if (h.kind === 'number') return [h.value, String(h.value)]
  const n = Number(h.value)
  return allDigits(h.value) && Number.isSafeInteger(n) && String(n) === h.value
    ? [h.value, n]
    : [h.value]
}

/** The request path's raw segments and its raw query (`null`: no query). */
function splitTarget(pathAndQuery: string): {
  readonly segs: string[]
  readonly query: string | null
} {
  const at = pathAndQuery.indexOf('?')
  return at < 0
    ? { segs: pathAndQuery.split('/'), query: null }
    : { segs: pathAndQuery.slice(0, at).split('/'), query: pathAndQuery.slice(at + 1) }
}

/** The probe's own request names `h` positively: a whole raw path segment, or a view-credited JSON body scalar. */
function probeNames(p: FactEvidenceProjection, probe: CustodyArm, h: EntityHandle): boolean {
  if (splitTarget(probe.fact.pathAndQuery).segs.includes(String(h.value))) return true
  return handleScalars(h).some(needle => {
    const walk = p.view.walkPayload(probe.ref, 'request', needle)
    return walk.kind === 'present' && 'credited' in p.view.foldWalkForCredit(walk, 'present')
  })
}

/**
 * Whether the arm's response may show `token` (only `false` rules it out): an unread body, a bounded raw occurrence of
 * a decimal token (any occurrence of another), or an escape form (`\u`, `&#`) the kernel does not decode.
 */
function mayShow(p: FactEvidenceProjection, arm: CustodyArm, token: string): boolean {
  const body = p.view.rawBodyText(arm.ref, 'response')
  if ('kind' in body) return body.suffix !== 'envelope_absent'
  const text = p.view.read(body)
  const shown = allDigits(token) ? boundedContains(text, token) : text.includes(token)
  return shown || text.includes('\\u') || text.includes('&#')
}

/** Wire refusal of the unissued control: forbidden, non-gone not-found, or a validation refusal (400 / 422). */
function isRefusal(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldStatus(p.view.read(p.view.status(arm.ref)))
  return (
    o.kind === 'forbidden' ||
    (o.kind === 'not_found' && !o.gone) ||
    (o.kind === 'refused' && o.refusal === 'validation')
  )
}

/**
 * R3-05 a5a9 r5 (`c60-cc20b2bce6`): a sealed two-arm relation (`same` / `before` leaves) read three ways, never collapsed
 * to `.ok`. `bound`: discharged. `unrelated`: a positive wire contradiction (another origin, object, operation, principal
 * or header plane, or an arm surely after / concurrent with the other). `undecidable`: neither (a shared-value or
 * anonymous principal, an unrecorded or repeated header plane, an unordered or unsealed arm); every veto fails closed.
 */
export type SealedRelation =
  | { readonly kind: 'bound' }
  | { readonly kind: 'unrelated' }
  | { readonly kind: 'undecidable'; readonly reason: PairCause }
type PairCause = ObligationCauseByLeaf['same' | 'before'] | ObligationArmUnsealed

function assertNeverRelation(r: never): never {
  throw new TypeError(`unknown sealed relation ${JSON.stringify(r)}`)
}

/**
 * Reads `r` (a relation of `a` to `b` over `axis`, `[]` for order only). `bind()` reports its first unobserved axis
 * ahead of any contradiction, so an unobserved miss is `unrelated` only when one `axis` dimension alone decides it:
 * a contradiction, or an unbound `object` on a decided origin and operation (both planes read, neither body lossy), i.e.
 * another exact target (`bind()` spells that `object_unobserved` too: a path may alias, so only alias-aware vetoes read
 * other routes).
 */
export function sealedRelation(
  p: FactEvidenceProjection,
  r: { readonly ok: true } | { readonly ok: false; readonly cause: PairCause },
  pair: { readonly a: CustodyArm; readonly b: CustodyArm; readonly axis: readonly SameAxis[] },
): SealedRelation {
  if (r.ok) return { kind: 'bound' }
  const c = r.cause
  switch (c.kind) {
    case 'not_before':
      return c.relation === 'unordered' ? { kind: 'undecidable', reason: c } : { kind: 'unrelated' }
    case 'unbound': {
      if (c.miss.fact.kind === 'contradicted') return { kind: 'unrelated' }
      const on = (d: SameAxis) => p.view.bind(pair.a.ref, pair.b.ref, [d], { baseline: null })
      const contradicts = (d: SameAxis): boolean => {
        const one = on(d)
        return 'kind' in one && one.fact.kind === 'contradicted'
      }
      const decided = (d: SameAxis): boolean => !('kind' in on(d)) || contradicts(d)
      const otherTarget =
        pair.axis.includes('object') &&
        'kind' in on('object') &&
        decided('origin') &&
        decided('operation')
      return otherTarget || pair.axis.some(contradicts)
        ? { kind: 'unrelated' }
        : { kind: 'undecidable', reason: c }
    }
    case 'arm_unsealed':
      return { kind: 'undecidable', reason: c }
    default:
      return assertNeverRelation(c)
  }
}

/** Credit polarity: only a discharged binding (or order) counts; an undecidable one never credits. */
export function isBound(rel: SealedRelation): boolean {
  switch (rel.kind) {
    case 'bound':
      return true
    case 'unrelated':
    case 'undecidable':
      return false
    default:
      return assertNeverRelation(rel)
  }
}
/** Veto polarity over a scope or order: `bound` or `undecidable` may relate; only a contradiction rules it out. */
export function mayRelate(rel: SealedRelation): boolean {
  switch (rel.kind) {
    case 'bound':
    case 'undecidable':
      return true
    case 'unrelated':
      return false
    default:
      return assertNeverRelation(rel)
  }
}
/**
 * Veto polarity over the after read's own request or object: `bound` runs `check`, `unrelated` skips, and
 * `undecidable` (a principal or plane the wire cannot tell apart from it) vetoes outright, never skips.
 */
export function vetoOnRequest(rel: SealedRelation, check: () => boolean): boolean {
  switch (rel.kind) {
    case 'bound':
      return check()
    case 'unrelated':
      return false
    case 'undecidable':
      return true
    default:
      return assertNeverRelation(rel)
  }
}

const PRINCIPAL = need({ kind: 'same', a: 'x', b: 'y', axis: ['principal'] }, 'unbound')
/** How `b`'s principal relates to `a`'s (credit polarity reads `bound` only; veto polarity `mayRelate`). */
function principalRelation(
  p: FactEvidenceProjection,
  a: CustodyArm,
  b: CustodyArm,
): SealedRelation {
  const arms = { x: a.fact.exchangeId, y: b.fact.exchangeId }
  const r = evaluateObligationTree(PRINCIPAL, p.view, { arms, groups: {} })
  return sealedRelation(p, r, { a, b, axis: ['principal'] })
}
const onPrincipal = (p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean =>
  isBound(principalRelation(p, a, b))
const mayShareP = (p: FactEvidenceProjection, a: CustodyArm, b: CustodyArm): boolean =>
  mayRelate(principalRelation(p, a, b))

/** A whole decoded JSON request body (`undefined`: bodyless; `null`: unread, undecodable or not JSON). */
function requestJsonOf(p: FactEvidenceProjection, arm: CustodyArm): unknown {
  const body = sealedRequestBody(p, arm)
  if (body.kind === 'bodyless') return undefined
  if (body.kind === 'unread' || body.codec?.kind !== 'json') return null
  const wire = readRequestWireBody(body.text, undefined)
  return wire.kind === 'raw_wire' && wire.decoded.ok ? wire.decoded.value : null
}

/**
 * Walks `a` (the probe's) and `b` in lockstep: every scalar of `a` typed-equal to a spelling of `h` is a hole whose `b`
 * scalar (same JSON type) is pushed to `holes`; everything else must be equal (own key sets, array lengths, scalars).
 */
function sameButHoles(
  a: unknown,
  b: unknown,
  h: readonly (string | number)[],
  holes: string[],
): boolean {
  if (Array.isArray(a))
    return (
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((x, i) => sameButHoles(x, b[i], h, holes))
    )
  if (a !== null && typeof a === 'object') {
    if (b === null || typeof b !== 'object' || Array.isArray(b)) return false
    const [ka, kb] = [Object.keys(a).sort(), Object.keys(b).sort()]
    if (ka.length !== kb.length || ka.some((k, i) => k !== kb[i])) return false
    const [ra, rb] = [a as Record<string, unknown>, b as Record<string, unknown>]
    return ka.every(k => sameButHoles(ra[k], rb[k], h, holes))
  }
  if (h.includes(a as string | number)) {
    if (typeof b !== typeof a || (typeof b !== 'string' && typeof b !== 'number')) return false
    holes.push(String(b))
    return true
  }
  return a === b
}

/**
 * `x`'s request is the probe's with every occurrence of `h` (whole path segments, JSON body scalars) swapped for ONE
 * other token (a decimal integer for a numeric or decimal `h`), everything else equal (origin, method, query, every
 * other segment and leaf); that token, else `null` (a query-plane or non-JSON body reference fails closed).
 */
function swappedInteger(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  x: CustodyArm,
  h: EntityHandle,
): string | null {
  const [a, b] = [probe.fact, x.fact]
  if (a.origin !== b.origin || a.method.trim().toUpperCase() !== b.method.trim().toUpperCase())
    return null
  const [ta, tb] = [splitTarget(a.pathAndQuery), splitTarget(b.pathAndQuery)]
  const text = String(h.value)
  if (ta.query !== tb.query || (ta.query !== null && ta.query.includes(text))) return null
  if (ta.segs.length !== tb.segs.length) return null
  const holes: string[] = []
  for (const [i, seg] of ta.segs.entries()) {
    if (seg === text) holes.push(tb.segs[i] ?? '')
    else if (tb.segs[i] !== seg) return null
  }
  const [ja, jb] = [requestJsonOf(p, probe), requestJsonOf(p, x)]
  if (ja === null || jb === null || (ja === undefined) !== (jb === undefined)) return null
  if (ja !== undefined && !sameButHoles(ja, jb, handleScalars(h), holes)) return null
  const [n] = holes
  const decimal = h.kind === 'number' || allDigits(text)
  const kind = decimal ? allDigits(n ?? '') : (n ?? '').length > 0
  return n !== undefined && n !== text && kind && holes.every(v => v === n) ? n : null
}

/**
 * `exclusiveHandleMiss` (module doc): the attach container handle `h` is the prober's alone, else the miss. A fact the
 * seal did not admit may hide a collision (fail closed).
 */
function exclusiveHandleMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  h: EntityHandle,
): ExclusivityReject | null {
  if (!probeNames(p, probe, h)) return 'attach_probe_unbound'
  const text = String(h.value)
  const arms = p.facts.map(f => p.arm(f))
  for (const arm of arms) {
    if (arm === null) return 'attach_container_collision'
    if (arm === probe || p.view.order(probe.ref, arm.ref) === 'before') continue
    if (onPrincipal(p, probe, arm)) continue
    if (foldStatus(p.view.read(p.view.status(arm.ref))).kind === 'ok' && mayShow(p, arm, text))
      return 'attach_container_collision'
  }
  if (h.kind === 'string' && !allDigits(h.value)) return null
  const refused = arms.some(x => {
    if (x === null || x === probe || !onPrincipal(p, probe, x) || !isRefusal(p, x)) return false
    return unissuedRefused(p, probe, x, h, arms)
  })
  return refused ? null : 'attach_container_unissued_unrefused'
}

/**
 * `x` is the prober's wire-refused twin of the probe naming an unissued token in `h`'s place (`swappedInteger`). A
 * refusal echoing the token issues nothing: only another response may show it.
 */
function unissuedRefused(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  x: CustodyArm,
  h: EntityHandle,
  arms: readonly (CustodyArm | null)[],
): boolean {
  if (x === probe || !onPrincipal(p, probe, x) || !isRefusal(p, x)) return false
  const n = swappedInteger(p, probe, x, h)
  return n !== null && arms.every(o => o === x || (o !== null && !mayShow(p, o, n)))
}

/** The create is a served server-minted entity at `path`, its `addressed` reads slot it, and `issuance` holds. */
function minted(
  p: FactEvidenceProjection,
  create: CustodyArm,
  path: CodecPath,
  addressed: readonly CustodyArm[],
  issuance: Issuance,
): Minted {
  const doc = codecDocumentOf(p, create)
  const custody = assessEntityRequestCustody(p, create, doc, path, addressed)
  if (custody.kind !== 'minted') return { kind: 'not_minted' }
  const bound = bindCreatedEntity(doc, path)
  if (!bound.ok) return { kind: 'not_minted' }
  if (!custody.slotted) return { kind: 'unslotted' }
  switch (issuance.kind) {
    case 'owner_own':
      return { kind: 'minted', binding: bound.binding }
    case 'probe_reference': {
      const miss = exclusiveHandleMiss(p, issuance.probe, bound.binding.handle)
      return miss === null
        ? { kind: 'minted', binding: bound.binding }
        : { kind: 'not_exclusive', reject: miss }
    }
    default:
      return assertNeverIssuance(issuance)
  }
}

function assertNeverIssuance(i: never): never {
  throw new TypeError(`unknown issuance ${JSON.stringify(i)}`)
}

function judgeAttach(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'rehome_attach' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  const minted_ = minted(p, m.proberContainer, m.containerHandlePath, [], {
    kind: 'probe_reference',
    probe,
  })
  if (minted_.kind === 'not_exclusive') return no(minted_.reject)
  if (minted_.kind !== 'minted') return no('attach_container_not_server_minted')
  const container = minted_.binding
  // Every owner read before the probe holds one same readable leaf at `containerPath`, never the prober's handle.
  const held = new Set<string>()
  for (const arm of reads) {
    const doc = boundDocument(ownerRead(p, arm), entity)
    if (doc === null) return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
    const at = readCodecPath(doc, m.containerPath)
    if (!at.ok) return no('attach_container_unread')
    if (namesHandle(doc, m.containerPath, container.handle))
      return no('attach_before_holds_container')
    held.add(JSON.stringify(at.leaf))
  }
  if (held.size !== 1) return no('stability_drift')
  const after = boundDocument(ownerRead(p, e.ownerAfter), entity)
  if (after === null || !namesHandle(after, m.containerPath, container.handle))
    return no('attach_after_unbound')
  return { ok: true, target: 'rehome', move: 'rehome_attach' }
}

function judgeSeizure(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'rehome_seizure' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  for (const arm of reads)
    if (boundDocument(ownerRead(p, arm), entity) === null)
      return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
  const after = foldSealedOutcome(p.view, e.ownerAfter.ref)
  if (after.kind === 'denied' && after.outcome.kind === 'unauthenticated')
    return no('seizure_owner_unauthenticated')
  if (!wireDenied(p, e.ownerAfter)) return no('seizure_owner_not_denied')
  if (!wireDenied(p, m.proberBefore)) return no('seizure_prober_held_before')
  if (boundDocument(ownerRead(p, m.proberAfter), entity) === null)
    return no('seizure_prober_not_served')
  const minted_ = minted(p, m.ownerTwinCreate, e.entityPath, [m.ownerTwinAfter], {
    kind: 'owner_own',
  })
  if (minted_.kind === 'unslotted') return no('seizure_twin_read_unbound')
  if (minted_.kind !== 'minted') return no('seizure_twin_not_server_minted')
  const twin = minted_.binding
  if (String(twin.handle.value) === String(entity.handle.value))
    return no('seizure_twin_not_distinct')
  if (!twinLine(e.ownerAfter, m.ownerTwinAfter, entity.handle, twin.handle))
    return no('seizure_twin_read_unbound')
  return boundDocument(ownerRead(p, m.ownerTwinAfter), twin) === null
    ? no('owner_credential_not_honoured')
    : { ok: true, target: 'rehome', move: 'rehome_seizure' }
}

/** The JSON container at exactly `path` (own keys, in-range indexes), else `undefined`. */
function containerAt(root: unknown, path: CodecPath): unknown {
  let at = root
  for (const seg of path) {
    if (seg.kind === 'key') {
      if (at === null || typeof at !== 'object' || Array.isArray(at) || !Object.hasOwn(at, seg.key))
        return undefined
      at = (at as Record<string, unknown>)[seg.key]
    } else {
      if (!Array.isArray(at) || !Number.isSafeInteger(seg.index) || seg.index < 0) return undefined
      if (seg.index >= at.length) return undefined
      at = at[seg.index]
    }
  }
  return at
}

/** A member's structural shape: its own key set (an object), else its JSON kind. */
function shapeOf(member: unknown): string {
  if (Array.isArray(member)) return 'array'
  if (member === null || typeof member !== 'object') return typeof member
  return JSON.stringify(Object.keys(member).sort())
}

/** The listing's distinct member handles (each to its shape) in one served whole JSON listing, else `null`. */
export function memberHandles(
  read: SmallDomainOwnerRead,
  m: { readonly membersPath: CodecPath; readonly memberHandlePath: CodecPath },
): ReadonlyMap<string, string> | null {
  if (read.kind !== 'served' || read.document.kind !== 'json') return null
  const list = containerAt(read.document.root, m.membersPath)
  if (!Array.isArray(list)) return null
  const out = new Map<string, string>()
  for (const member of list) {
    const at = readCodecPath({ kind: 'json', root: member }, m.memberHandlePath)
    if (!at.ok || (at.leaf.kind !== 'string' && at.leaf.kind !== 'number')) return null
    const h = String(at.leaf.value)
    if (h.length === 0 || out.has(h)) return null
    out.set(h, shapeOf(member))
  }
  return out
}

/**
 * The probe's own request removes `h` from the listing: an RFC 9110 bodyless `DELETE` whose request line is exactly the
 * listing's path (its query dropped) plus one segment, the handle (exact raw text; any query, body or other path fails
 * closed). A sub-resource write naming the entity expresses no removal of its membership.
 */
function removesMember(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  listing: CustodyArm,
  h: EntityHandle,
): boolean {
  const handle = String(h.value)
  if (probe.fact.method.trim().toUpperCase() !== 'DELETE') return false
  if (sealedRequestBody(p, probe).kind !== 'bodyless') return false
  if (handle.length === 0 || handle.includes('/') || handle.includes('?')) return false
  const [collection = ''] = listing.fact.pathAndQuery.split('?')
  return collection.length > 0 && probe.fact.pathAndQuery === `${collection}/${handle}`
}

function judgeRemoval(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: Extract<RehomeMove<CustodyArm>, { readonly kind: 'collection_removal' }>,
  entity: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  if (!removesMember(p, probe, m.listingBefore, entity.handle)) return no('removal_probe_unbound')
  for (const arm of reads)
    if (boundDocument(ownerRead(p, arm), entity) === null)
      return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
  if (!wireDenied(p, m.proberListing)) return no('collection_shared_with_prober')
  const before = memberHandles(ownerRead(p, m.listingBefore), m)
  const after = memberHandles(ownerRead(p, m.listingAfter), m)
  if (before === null || after === null) return no('removal_members_unread')
  const h = String(entity.handle.value)
  if (!before.has(h)) return no('removal_entity_not_member')
  // QA `c60-dec6be3e92`: a denied cited view (`?view=mine`) never vouches for an uncited served prober listing read.
  if (proberSeesCollection(p, probe, arm => onListingPath(arm, m.listingBefore), before))
    return no('collection_shared_with_prober')
  if (after.size !== before.size - 1 || after.has(h) || [...after.keys()].some(x => !before.has(x)))
    return no('removal_not_exact')
  if (after.size === 0) return no('removal_no_survivor')
  return boundDocument(ownerRead(p, e.ownerAfter), entity) === null
    ? no('removal_entity_not_intact')
    : { ok: true, target: 'rehome', move: 'collection_removal' }
}

type Birth = Extract<RehomeMove<CustodyArm>, { readonly kind: 'collection_birth' }>

/** A non-probe write may lie in the listing window (only a provable outside placement clears), or the broker's quiesce fails. */
function birthWindowIntruded(p: FactEvidenceProjection, probe: CustodyArm, m: Birth): boolean {
  if (originQuiesceReject(m.originQuiesce, 'write') !== null) return true
  const window = { open: m.listingBefore.ref, close: m.listingAfter.ref }
  return p.facts.some(fact => {
    const arm = p.arm(fact)
    if (arm === null) return true
    if (arm === probe) return false
    const at = p.view.placeIn(arm.ref, window)
    if (at === 'before' || at === 'after') return false
    const op = p.view.decodedOperation(arm.ref)
    return !(op.ok && op.value.isReadOperation)
  })
}

/** First sight of the child: minted in the probe's served response, shown by no response not surely after it. */
export function birthChild(p: FactEvidenceProjection, probe: CustodyArm, m: Birth): string | null {
  const doc = codecDocumentOf(p, probe)
  if (assessEntityRequestCustody(p, probe, doc, m.createdHandlePath, []).kind !== 'minted')
    return null
  const at = readCodecPath(doc, m.createdHandlePath)
  if (!at.ok || (at.leaf.kind !== 'string' && at.leaf.kind !== 'number')) return null
  const h = String(at.leaf.value)
  if (h.length === 0) return null
  for (const fact of p.facts) {
    const arm = p.arm(fact)
    if (arm === null) return null
    if (arm !== probe && p.view.order(probe.ref, arm.ref) !== 'before' && mayShow(p, arm, h))
      return null
  }
  return h
}

/** RFC 9110 15.4.1: `300 Multiple Choices` serves a representation list (no redirect target required). */
const HTTP_MULTIPLE_CHOICES = 300

/**
 * Whether `arm`'s wire status may stand on a served view: a `2xx`, a `300` (representation list), a `304` (the view the
 * caller already holds) or no readable final status. Any other status (a redirect, a `4xx` refusal, a `5xx`) shows no
 * collection.
 */
function mayShowView(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldStatus(p.view.read(p.view.status(arm.ref)))
  if (o.kind === 'ambiguous') return o.band !== 'client'
  return o.kind === 'ok' || o.status === HTTP_NOT_MODIFIED || o.status === HTTP_MULTIPLE_CHOICES
}

/**
 * 2T-1 contradicted on the wire: a prober exchange that is not surely after the probe, may stand on a served view
 * (`mayShowView`) and is not wire-denied `addresses` the collection and may show it (a pre-existing member; any such
 * exchange when it starts empty). A denied owner-only view never refutes a listing the prober is served. A birth
 * addresses the parent's path (`underParent`); a removal the listing's own path (`onListingPath`).
 */
function proberSeesCollection(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  addresses: (arm: CustodyArm) => boolean,
  before: ReadonlyMap<string, string>,
): boolean {
  return p.facts.some(fact => {
    const arm = p.arm(fact)
    if (arm === null) return true
    if (arm === probe || !mayShareP(p, probe, arm) || !mayShowView(p, arm)) return false
    if (wireDenied(p, arm) || p.view.order(probe.ref, arm.ref) === 'before') return false
    if (!addresses(arm)) return false
    return before.size === 0 || [...before.keys()].some(h => mayShow(p, arm, h))
  })
}

/**
 * `arm`'s raw request path (query dropped, one trailing `/` folded) is the listing's: any other query reads the same
 * collection. A percent-escape the kernel does not decode may alias it, so it addresses the listing (veto polarity).
 */
function onListingPath(arm: CustodyArm, listing: CustodyArm): boolean {
  const path = (a: CustodyArm): string => {
    const [raw = ''] = a.fact.pathAndQuery.split('?')
    return raw.length > 1 && raw.endsWith('/') ? raw.slice(0, -1) : raw
  }
  const own = path(arm)
  return own.includes('%') || own === path(listing)
}

/**
 * The request path's segments as a lenient server routes them: path parameters dropped, one percent-decoding pass (a
 * malformed escape kept literally), encoded separators split, empty and dot segments resolved.
 */
function routedSegments(arm: CustodyArm): readonly string[] {
  const [target = ''] = arm.fact.pathAndQuery.split('#')
  const [path = ''] = target.split('?')
  const out: string[] = []
  for (const raw of path.split('/')) {
    const [segment = ''] = raw.split(';')
    for (const part of percentDecodedOnce(segment).replaceAll('\\', '/').split('/')) {
      if (part === '..') out.pop()
      else if (part !== '' && part !== '.') out.push(part)
    }
  }
  return out
}

function matchesParentSlot(
  route: readonly string[],
  own: readonly string[],
  h: EntityHandle,
): boolean {
  const collection = route.at(-1)
  const at = collection === undefined ? -1 : own.indexOf(collection)
  if (at < 0 || own[at + 1] !== String(h.value)) return false
  let from = 0
  return own.slice(0, at).every(segment => (from = route.indexOf(segment, from) + 1) > 0)
}

/**
 * Veto polarity of `bindsServerMintedHandleAtSlot`: only the path addresses an entity (CE-01), so only the path is
 * read. `arm` is under the parent `h` when `h` is the segment right after the create's collection, every earlier segment
 * a create route literal in create order — checked against both the exact create segments `bindsServerMintedHandleAtSlot`
 * reads and their leniently-routed form so `credit => veto` holds on every create path. The query, body and headers
 * never rule a read in or out: a repeated key or an undecoded body neither hides the parent's own listing nor turns
 * another path into it (R3-05 `c60-e301af462a`).
 */
function underParent(create: CustodyArm, arm: CustodyArm, h: EntityHandle): boolean {
  const own = routedSegments(arm)
  const exact = requestPathSegments(create.fact.pathAndQuery)
  return (
    (exact !== null && matchesParentSlot(exact, own, h)) ||
    matchesParentSlot(routedSegments(create), own, h)
  )
}

function judgeBirth(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: Birth,
  parent: EntityBinding,
  reads: readonly CustodyArm[],
): RehomeResult {
  // 2T-1 binds to the collection the probe writes into: every listing arm addresses the parent at its item path slot.
  const listings = [m.listingBefore, m.listingReRead, m.listingAfter, m.proberListing]
  if (!listings.every(arm => bindsServerMintedHandleAtSlot(p, e.create, arm, parent.handle).ok))
    return no('birth_listing_parent_unbound')
  if (!wireDenied(p, m.proberListing)) return no('collection_shared_with_prober')
  const ctrl = e.outsider.ctrl
  if (mayShareP(p, probe, ctrl) || mayShareP(p, e.create, ctrl))
    return no('2t_shared_workspace_ambiguous')
  if (birthWindowIntruded(p, probe, m)) return no('birth_window_intruded')
  const child = birthChild(p, probe, m)
  if (child === null) return no('birth_child_not_fresh')
  const before = memberHandles(ownerRead(p, m.listingBefore), m)
  const reRead = memberHandles(ownerRead(p, m.listingReRead), m)
  const after = memberHandles(ownerRead(p, m.listingAfter), m)
  if (before === null || reRead === null || after === null) return no('birth_members_unread')
  if (proberSeesCollection(p, probe, arm => underParent(e.create, arm, parent.handle), before))
    return no('collection_shared_with_prober')
  if (reRead.size !== before.size || [...reRead.keys()].some(x => !before.has(x)))
    return no('stability_drift')
  if (before.has(child)) return no('birth_member_preexisting')
  const born = after.get(child)
  if (born === undefined) return no('birth_member_missing')
  if (after.size !== before.size + 1 || [...before.keys()].some(x => !after.has(x)))
    return no('birth_not_exact')
  if (before.size > 0 && ![...before.values()].includes(born)) return no('birth_shape_mismatch')
  const fk = containerAt(requestJsonOf(p, probe), m.probeFkPath)
  if (
    (typeof fk !== 'string' && typeof fk !== 'number') ||
    String(fk) !== String(parent.handle.value)
  )
    return no('birth_fk_unbound')
  const arms = p.facts.map(f => p.arm(f))
  if (!unissuedRefused(p, probe, m.unissuedFkControl, parent.handle, arms))
    return no('birth_fk_unissued_unrefused')
  for (const arm of reads)
    if (boundDocument(ownerRead(p, arm), parent) === null)
      return no(arm === e.ownerBefore ? 'before_entity_unbound' : 'stability_drift')
  return boundDocument(ownerRead(p, e.ownerAfter), parent) === null
    ? no('birth_parent_not_intact')
    : { ok: true, target: 'rehome', move: 'collection_birth' }
}

/** The custody tree of the move over its sealed arms. */
function moveCustody(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
  m: RehomeMove<CustodyArm>,
): RehomeMiss | null {
  const base = {
    create: e.create.fact.exchangeId,
    write: probe.fact.exchangeId,
    readback: e.ownerAfter.fact.exchangeId,
  }
  const groups = { otherWrites: e.otherWrites }
  const id = (a: CustodyArm): string => a.fact.exchangeId
  const r = (() => {
    switch (m.kind) {
      case 'rehome_attach':
        return evaluateObligationTree(ATTACH_CUSTODY, p.view, {
          arms: { ...base, container: id(m.proberContainer) },
          groups: {},
        })
      case 'rehome_seizure': {
        const arms = {
          ...base,
          proberBefore: id(m.proberBefore),
          proberAfter: id(m.proberAfter),
          twinCreate: id(m.ownerTwinCreate),
          twinAfter: id(m.ownerTwinAfter),
        }
        return evaluateObligationTree(SEIZURE_CUSTODY, p.view, { arms, groups })
      }
      case 'collection_removal': {
        const arms = {
          ...base,
          listingBefore: id(m.listingBefore),
          listingAfter: id(m.listingAfter),
          proberListing: id(m.proberListing),
        }
        return evaluateObligationTree(REMOVAL_CUSTODY, p.view, { arms, groups })
      }
      case 'collection_birth': {
        const arms = {
          ...base,
          listingBefore: id(m.listingBefore),
          listingReRead: id(m.listingReRead),
          listingAfter: id(m.listingAfter),
          proberListing: id(m.proberListing),
          unissued: id(m.unissuedFkControl),
        }
        return evaluateObligationTree(BIRTH_CUSTODY, p.view, { arms, groups })
      }
      default:
        return assertNeverMove(m)
    }
  })()
  return r.ok ? null : no(r.code)
}

const SAME_REQUEST = need({ kind: 'same', a: 'x', b: 'y', axis: SAME_READ }, 'unbound')

/** How the arm relates to `target`'s exact request (origin, object, operation, principal, header plane). */
function sameRequest(
  p: FactEvidenceProjection,
  target: CustodyArm,
  arm: CustodyArm,
): SealedRelation {
  const arms = { x: target.fact.exchangeId, y: arm.fact.exchangeId }
  const r = evaluateObligationTree(SAME_REQUEST, p.view, { arms, groups: {} })
  return sealedRelation(p, r, { a: target, b: arm, axis: SAME_READ })
}
/** An early sight gated on `target`'s exact request (`vetoOnRequest`: an undecidable arm may already show it). */
const onRequest =
  (p: FactEvidenceProjection, target: CustodyArm, shows: (arm: CustodyArm) => boolean) =>
  (arm: CustodyArm): boolean =>
    vetoOnRequest(sameRequest(p, target, arm), () => shows(arm))

/** Veto polarity: the arm may be served (any `ok` but an empty one, an unsealed or ambiguous outcome included). */
export function mayServe(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return outcomeAdmits(o, 'ok', 'veto') && !(o.kind === 'ok' && o.payload === 'empty')
}

/** An early after-state reader and its window: a sealed exchange not surely before `since` (its before read). */
export type AfterSight = {
  readonly since: CustodyArm
  readonly shows: (arm: CustodyArm) => boolean
}

/**
 * R3-05 a5a9 (`c60-0702bc9c75` class): the move's after state as early reads of `afterServedBeforeProbe`
 * (`./state-transition-stage.ts`), which runs each on every sealed exchange served wholly before the probe and not before
 * its `since` (`anchor`: the owner's last pre-probe entity read); `shows`: the arm may already show the after state.
 *  - `rehome_attach`: a served read binding the entity holds the prober's container handle at `containerPath`;
 *  - `rehome_seizure`: the owner's exact readback request is wire-denied, or the prober's exact after request serves
 *    the entity (or may be served with no bound reading); (a5a9 r2, `c60-b745401dd0`) the prober side also opens at
 *    `proberBefore`, the prober's own before read, so an uncited prober read before the owner's re-read still vetoes;
 *  - `collection_removal`: the owner's exact listing request serves a listing without the entity (or may be served
 *    with no decidable member set), opening at `listingBefore` (a5a9 r2: an entity re-read never reads the listing);
 *  - `collection_birth`: `null`, its child is first-sight (`birthChild` rejects any response not surely after the probe
 *    that may show it).
 * An unbindable entity or container vetoes every early read (fail closed; the value layer never confirms one).
 */
export function rehomeAfterShown(
  p: FactEvidenceProjection,
  e: SmallDomainTransitionEffect,
  m: RehomeMove<CustodyArm>,
  anchor: CustodyArm,
): readonly AfterSight[] | null {
  const vetoAll = [{ since: anchor, shows: () => true }]
  const bound = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  if (!bound.ok) return vetoAll
  const entity = bound.binding
  switch (m.kind) {
    case 'rehome_attach': {
      const container = bindCreatedEntity(
        codecDocumentOf(p, m.proberContainer),
        m.containerHandlePath,
      )
      if (!container.ok) return vetoAll
      const shows = (arm: CustodyArm): boolean => {
        const doc = boundDocument(ownerRead(p, arm), entity)
        if (doc !== null) return namesHandle(doc, m.containerPath, container.binding.handle)
        return onRequest(
          p,
          e.ownerAfter,
          x => ownerRead(p, x).kind === 'unsettled' && mayServe(p, x),
        )(arm)
      }
      return [{ since: anchor, shows }]
    }
    case 'rehome_seizure': {
      const prober = onRequest(
        p,
        m.proberAfter,
        arm =>
          boundDocument(ownerRead(p, arm), entity) !== null ||
          (ownerRead(p, arm).kind === 'unsettled' && mayServe(p, arm)),
      )
      const owner = onRequest(p, e.ownerAfter, arm => wireDenied(p, arm))
      return [
        { since: anchor, shows: arm => owner(arm) || prober(arm) },
        { since: m.proberBefore, shows: prober },
      ]
    }
    case 'collection_removal': {
      const h = String(entity.handle.value)
      const shows = onRequest(p, m.listingAfter, arm => {
        const members = memberHandles(ownerRead(p, arm), m)
        return members === null ? mayServe(p, arm) : !members.has(h)
      })
      return [{ since: m.listingBefore, shows }]
    }
    case 'collection_birth':
      return null
    default:
      return assertNeverMove(m)
  }
}

/**
 * Judges a `rehome` target on its sealed arms (module doc); `null`: the target is no rehome (the field / existence
 * value layer judges it). The shared small-domain custody bar is the evaluator's.
 */
export function judgeRehomeMove(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: SmallDomainTransitionEffect,
): RehomeResult | null {
  if (e.target.kind !== 'rehome') return null
  const m = e.target.move
  const custody = moveCustody(p, probe, e, m)
  if (custody !== null) return custody
  const bound = bindCreatedEntity(codecDocumentOf(p, e.create), e.entityPath)
  if (!bound.ok) return no('rehome_entity_unbound')
  const reads = [e.ownerBefore, ...(e.stability.kind === 're_read' ? [e.stability.arm] : [])]
  switch (m.kind) {
    case 'rehome_attach':
      return judgeAttach(p, probe, e, m, bound.binding, reads)
    case 'rehome_seizure':
      return judgeSeizure(p, e, m, bound.binding, reads)
    case 'collection_removal':
      return judgeRemoval(p, probe, e, m, bound.binding, reads)
    case 'collection_birth':
      return judgeBirth(p, probe, e, m, bound.binding, reads)
    default:
      return assertNeverMove(m)
  }
}
