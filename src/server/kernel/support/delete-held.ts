/**
 * R3-05 (`c60-6dbc86ae99`, `c60-457e81e305`, `c60-df78002554`): the ONE delete-held predicate every kernel delete
 * effect credits through (`layer: kernel`; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist).
 *
 * A delete effect cites one owner readback that is gone. A clean app can still serve that one gone read (a flaky cache
 * path, a replica lag, a soft-delete race) and then serve the object again, so the cited read alone never proves the
 * delete. `deleteHeld` credits it only while the deletion HOLDS across the sealed window: every exchange not surely
 * before the readback (later, concurrent or unordered) that may be the owner's read of the readback's target is a
 * whole wire `404` / `410` by HTTP status (never a body code, an envelope guess or a served answer).
 *
 * "May be" is three-state over the sealed view's own `bind()` (the reading `sealedRelation` gives a veto): only a wire
 * contradiction on an axis, or another exact target (object unbound on a decided origin and operation), rules an
 * exchange out; an undecidable binding (an anonymous or shared-value principal, an unrecorded header plane) must hold
 * too. One exception rules a later exchange out on the principal axis (`recall-2c00bc0efc`): a wire-denied request
 * ATTESTED to carry no credential at all beside a credentialed owner, both header planes read once, is no owner read;
 * an anonymous served read, an owner `401` / `403`, an unread plane or an unattested custody (a null seal while
 * another window arm sealed broker custody: `5ca92ee35c`) still must hold. A window fact the seal refused, a truncated or lossy body, or an unobserved / repeated response header
 * fails closed. The cited readback's own gone reading stays the caller's (each path credits it on its own polarity).
 *
 * `recall-66fc7a5ad3`: a path that proves the delete by a whole `2xx` read (a collection minus the row, a GraphQL
 * all-null `data`, an emptied canary list) states that same gone reading as a {@link LaterGonePolarity}, so a repeated
 * quiet `2xx` owner read still reading the object gone holds the delete too. Only a whole sealed `ok` (never a `207` /
 * `208`, a partial envelope, a cut or unread body, a denial) is handed to the caller's check; the row reappearing fails
 * it. `recall-de00face97`: only a target that is itself such a whole `2xx` read carries that polarity; a delete proven
 * by a wire `404` / `410` stays `wire_not_found_only` (a later served `200` never reads it gone).
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceBindingDimension } from './evidence-binding-types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { credentialHeaderEntries } from './request-credentials.ts'
import {
  foldSealedOutcome,
  outcomeIsNotFound,
  outcomeIsWholeOk,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from './typed-outcome.ts'

type Axis = Exclude<EvidenceBindingDimension, 'delta'>
/** The readback's object: the same concrete object read by the same operation on its origin. */
export const TARGET_AXIS: readonly Axis[] = ['origin', 'object', 'operation']
/** The owner: the same principal as the owner's arm. */
export const OWNER_AXIS: readonly Axis[] = ['principal']
/** A projection (or any sealed view holder) and an arm read only through the view. */
type SealedWindow = Pick<FactEvidenceProjection, 'view'>
type SealedArm = Pick<CustodyArm, 'ref'>
/** Response headers whose unobserved or repeated reading leaves the read unreadable. */
const READ_HEADERS = ['content-type', 'location'] as const

/**
 * Whether `later` may relate to `anchor` over `axis` (veto polarity). `bind()` reports its first unobserved axis ahead
 * of any contradiction, so each axis is read alone: a contradicted one rules `later` out, as does an unbound `object`
 * on a decided origin and operation (another exact target; a path may alias, so only alias-aware vetoes read other
 * routes). Everything else (bound, or undecidable) may relate.
 */
export function mayRelate(
  p: SealedWindow,
  axis: readonly Axis[],
  anchor: SealedArm,
  later: SealedArm,
): boolean {
  const on = (d: Axis) => p.view.bind(anchor.ref, later.ref, [d], { baseline: null })
  const contradicts = (d: Axis): boolean => {
    const one = on(d)
    return 'kind' in one && one.fact.kind === 'contradicted'
  }
  if (axis.some(contradicts)) return false
  const decided = (d: Axis): boolean => !('kind' in on(d)) || contradicts(d)
  const otherTarget =
    axis.includes('object') && 'kind' in on('object') && decided('origin') && decided('operation')
  return !otherTarget
}

/** Whether `arm`'s request carried a principal credential: a credential header or any broker custody atom. */
function carriesCredential(arm: CustodyArm): boolean {
  const c = arm.fact.wireAuthCustody
  const custody =
    c !== null &&
    (c.wireCredentialAtoms.length > 0 ||
      c.livenessAblatedAtomHmac !== null ||
      (c.guestAtomHmacs?.length ?? 0) > 0)
  return custody || credentialHeaderEntries(arm.fact).length > 0
}

/**
 * Whether `arm`'s request is ATTESTED credential-free (veto polarity; R3-05 `5ca92ee35c`): its header plane names no
 * credential header (valued, empty or broker-attested), and its sealed broker custody attests zero wire atoms, nothing
 * withheld and no persona, or no window arm sealed any custody at all (the header plane is then the transcript's
 * only credential plane). A null seal beside sealed custody may be an unprojected or malformed broker record (a vault
 * credential off the header plane), never an anonymous request.
 */
function attestedCredentialFree(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const f = arm.fact
  if (f.hasAuthHeaders || f.attestedAuthHeaders.length > 0 || credentialHeaderEntries(f).length > 0)
    return false
  const c = f.wireAuthCustody
  if (c === null) return p.facts.every(x => x.wireAuthCustody === null)
  return (
    c.wireCredentialAtoms.length === 0 &&
    c.livenessAblatedAtomHmac === null &&
    c.hostPersonaBinding.kind === 'unbound' &&
    (c.guestAtomHmacs?.length ?? 0) === 0
  )
}

/**
 * `later` is a wire-denied request attested credential-free beside a credentialed `owner`: never the owner's read (an
 * anonymous denial says nothing of the object). Both header planes must read once (`requestPlane` binds or contradicts:
 * an unrecorded or repeated plane is no empty one); an envelope denial may sit on served data, so only a wire `401` /
 * `403` or auth-sink redirect counts.
 */
export function credentialFreeDenial(
  p: FactEvidenceProjection,
  owner: CustodyArm,
  later: CustodyArm,
): boolean {
  const planes = p.view.bind(owner.ref, later.ref, ['requestPlane'], { baseline: null })
  if ('kind' in planes && planes.fact.kind !== 'contradicted') return false
  if (!carriesCredential(owner) || !attestedCredentialFree(p, later)) return false
  const o = foldSealedOutcome(p.view, later.ref)
  return o.kind === 'denied' && o.basis !== 'envelope'
}

/**
 * How a later owner read of the readback target may still read the object gone: only a whole wire `404` / `410`, or
 * also a whole sealed `2xx` `ok` the caller's own pure gone check (the reading its delete credit rests on) admits.
 */
export type LaterGonePolarity =
  | { readonly kind: 'wire_not_found_only' }
  | { readonly kind: 'whole_ok_gone'; readonly stillGone: (later: FactExchange) => boolean }
const WIRE_NOT_FOUND_ONLY: LaterGonePolarity = Object.freeze({ kind: 'wire_not_found_only' })

/** A whole, readable wire `404` / `410` (a truncated / lossy body or an unread header plane never holds). */
function goneOnWire(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  // The typed wire fold: only RFC 9110 `404 Not Found` / `410 Gone` read as a wire `not_found` (never a body code).
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind === 'unsealed' || !outcomeIsNotFound(o.outcome) || o.outcome.source !== 'wire')
    return false
  const envelope = p.view.envelope(arm.ref).kind
  if (envelope !== 'complete' && envelope !== 'absent') return false
  return READ_HEADERS.every(name => {
    const values = p.view.wireHeaders(arm.ref, 'response', name)
    return !('kind' in values) && values.length <= 1
  })
}

/** A whole, readable sealed `2xx` `ok` (never a `207` / `208` or a partial envelope; a complete body; each read header
 * observed once). */
export function wholeOkRead(p: SealedWindow, arm: SealedArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  if (o.kind !== 'ok' || o.payload === 'partial' || !outcomeIsWholeOk(o.outcome)) return false
  if (p.view.envelope(arm.ref).kind !== 'complete') return false
  return READ_HEADERS.every(name => {
    const values = p.view.wireHeaders(arm.ref, 'response', name)
    return !('kind' in values) && values.length <= 1
  })
}

/** A {@link wholeOkRead} whose fact `polarity` reads as still gone. */
function goneOnWholeOk(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  polarity: LaterGonePolarity,
): boolean {
  switch (polarity.kind) {
    case 'wire_not_found_only':
      return false
    case 'whole_ok_gone':
      return wholeOkRead(p, arm) && polarity.stillGone(arm.fact)
    default:
      throw new TypeError(`unhandled gone polarity: ${String(polarity satisfies never)}`)
  }
}

/**
 * The deletion `target` (the cited owner readback) witnessed holds across `window` (every sealed fact of the round):
 * each window exchange not surely before `target` that may read `target`'s object as `owner`'s principal is a whole
 * wire `404` / `410` (or, under a `whole_ok_gone` `polarity`, a whole sealed `2xx` its check reads gone). `false` on any
 * other later served, denied, redirected, unreadable or truncated such read, and on any window fact the seal refused
 * (it may be that read). A read `windowEnded` admits says nothing of this deletion ({@link transcriptDeleteHeld}).
 */
export function deleteHeld(
  window: FactEvidenceProjection,
  target: CustodyArm,
  owner: CustodyArm,
  polarity: LaterGonePolarity = WIRE_NOT_FOUND_ONLY,
  windowEnded: (later: CustodyArm) => boolean = () => false,
): boolean {
  if (!window.owns(target) || !window.owns(owner)) return false
  // recall-de00face97: a later whole `2xx` holds only the credit's own gone reading. A target that is no whole `2xx`
  // itself (a wire `404` / `410`, an envelope not-found) admits only a later wire `404` / `410`, whatever the caller.
  const later = wholeOkRead(window, target) ? polarity : WIRE_NOT_FOUND_ONLY
  return window.facts.every(fact => {
    const arm = window.arm(fact)
    if (arm === null) return false
    if (arm.fact.exchangeId === target.fact.exchangeId) return true
    if (window.view.order(arm.ref, target.ref) === 'before') return true
    if (!mayRelate(window, TARGET_AXIS, target, arm)) return true
    if (!mayRelate(window, OWNER_AXIS, owner, arm)) return true
    if (credentialFreeDenial(window, owner, arm) || windowEnded(arm)) return true
    return goneOnWire(window, arm) || goneOnWholeOk(window, arm, later)
  })
}

/** The fact-graph oracles' delete claim over one whole transcript. */
export interface TranscriptDeleteHeldClaim {
  readonly exchanges: readonly FactExchange[]
  /** The cited owner readback that is gone (a wire `404` / `410`); its reader is the owner. */
  readonly readback: FactExchange
  /** `x` is an accepted write that provably may have put the readback's object back (credit polarity). */
  readonly recreates: (x: FactExchange) => boolean
}

/**
 * {@link deleteHeld} over a sealed transcript (`false` when the seal refuses it: fail closed). An accepted re-creation
 * provably after the readback ends the window: a read sent only after it completed says nothing of the deletion.
 */
export function transcriptDeleteHeld(c: TranscriptDeleteHeldClaim): boolean {
  const p = projectFactEvidence(c.exchanges, sealLiveEvidenceView)
  const readback = p?.arm(c.readback) ?? null
  if (p === null || readback === null) return false
  const ends = p.facts.flatMap(fact => {
    const arm = p.arm(fact)
    const after = arm !== null && p.view.order(readback.ref, arm.ref) === 'before'
    return after && c.recreates(fact) ? [arm] : []
  })
  return deleteHeld(p, readback, readback, WIRE_NOT_FOUND_ONLY, later =>
    ends.some(w => p.view.order(w.ref, later.ref) === 'before'),
  )
}
