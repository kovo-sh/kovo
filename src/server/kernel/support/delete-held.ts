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
 *
 * `c60-4a5f456bee`: the protocol-state step-up deletion credits through the same predicate
 * ({@link protocolStateDeleteHeld}), so {@link deleteHeld} reads any sealed arms ({@link DeleteHeldClaim}); a fact
 * transcript is one such claim. A deleted session is gone as a wire `401` of its own credential
 * (`wire_unauthenticated_only`): one transient `401` proves nothing once that session is served again. `c60-09eca32ad1`:
 * `forced_session_invalidation` credits principal_b's ended session through the same entry.
 */
import { foldTranscriptEntryOutcome } from '../../protocol/wire-outcome.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, ProtocolStateSealExchange } from '../evidence-view/types.ts'
import type { EvidenceBindingDimension } from './evidence-binding-types.ts'
import { bindEvidence } from './evidence-binding.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { credentialHeaderEntries } from './request-credentials.ts'
import {
  foldSealedOutcome,
  outcomeIsWholeOk,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from './typed-outcome.ts'

type Axis = Exclude<EvidenceBindingDimension, 'delta'>
/** The readback's object: the same concrete object read by the same operation on its origin. */
export const TARGET_AXIS: readonly Axis[] = ['origin', 'object', 'operation']
/** A whole session reaches every target of its origin. */
const ORIGIN_AXIS: readonly Axis[] = ['origin']
/** The owner: the same principal as the owner's arm. */
export const OWNER_AXIS: readonly Axis[] = ['principal']
/** A projection (or any sealed view holder) and an arm read only through the view. */
type SealedWindow = Pick<FactEvidenceProjection, 'view'>
type SealedArm = Pick<CustodyArm, 'ref'>
/** Response headers whose unobserved or repeated reading leaves the read unreadable. */
const READ_HEADERS = ['content-type', 'location'] as const

/** An arm beside the request record the caller sealed it from, when its projection keeps one. */
type RequestLine = Readonly<{ origin?: string | null; method: string; pathAndQuery: string }>
type RecordedArm = SealedArm & { readonly fact?: RequestLine; readonly exchange?: RequestLine }

/** Both arms sent the same request line and body to one origin: one target, even when its query has no single reading. */
function sameRequestText(p: SealedWindow, a: RecordedArm, b: RecordedArm): boolean {
  const [x, y] = [a.fact ?? a.exchange, b.fact ?? b.exchange]
  if (x === undefined || y === undefined) return false
  const body = ({ ref }: SealedArm): string | null => {
    const text = p.view.rawBodyText(ref, 'request')
    return 'kind' in text ? null : p.view.read(text)
  }
  const origin = { claim: x.origin ?? null, citation: y.origin ?? null }
  return (
    bindEvidence([{ dimension: 'origin', ...origin }]).bound &&
    x.method === y.method &&
    x.pathAndQuery === y.pathAndQuery &&
    body(a) === body(b)
  )
}

/**
 * Whether `later` may relate to `anchor` over `axis` (veto polarity). `bind()` reports its first unobserved axis ahead
 * of any contradiction, so each axis is read alone: a contradicted one rules `later` out, as does an unbound `object`
 * on a decided origin and operation (another exact target; a path may alias, so only alias-aware vetoes read other
 * routes), unless both sent the same request text. Everything else (bound, or undecidable) may relate.
 */
export function mayRelate(
  p: SealedWindow,
  axis: readonly Axis[],
  anchor: RecordedArm,
  later: RecordedArm,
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
  return !otherTarget || sameRequestText(p, anchor, later)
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
 * How a later owner read of the readback target may still read the object gone: only a whole wire `404` / `410`; that or
 * a whole sealed `2xx` `ok` the caller's own pure gone check (the reading its delete credit rests on) admits; or only a
 * whole wire `401` the caller's check reads as the same deleted session.
 */
export type LaterGonePolarity<X = FactExchange> =
  | { readonly kind: 'wire_not_found_only' }
  | { readonly kind: 'whole_ok_gone'; readonly stillGone: (later: X) => boolean }
  | { readonly kind: 'wire_unauthenticated_only'; readonly stillGone: (later: X) => boolean }
const WIRE_NOT_FOUND_ONLY = Object.freeze({ kind: 'wire_not_found_only' } as const)

/** Every {@link READ_HEADERS} response header of `arm` is observed, once at most. */
const readHeadersOnce = (p: SealedWindow, arm: SealedArm): boolean =>
  READ_HEADERS.every(name => {
    const values = p.view.wireHeaders(arm.ref, 'response', name)
    return !('kind' in values) && values.length <= 1
  })

type WireGoneKind = 'not_found' | 'unauthenticated'

/**
 * `arm`'s HTTP status alone reads as `kind`. The typed wire fold: only RFC 9110 `404` / `410` read as a wire
 * `not_found`, only `401` as a wire `unauthenticated` (never a body code).
 */
function wireOutcomeIs(p: SealedWindow, arm: SealedArm, kind: WireGoneKind): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  return o.kind !== 'unsealed' && o.outcome.kind === kind && o.outcome.source === 'wire'
}

/** A readable whole wire answer of `kind` (a truncated / lossy body or an unread header plane never holds). */
function wholeOnWire(p: SealedWindow, arm: SealedArm, kind: WireGoneKind): boolean {
  if (!wireOutcomeIs(p, arm, kind)) return false
  const envelope = p.view.envelope(arm.ref).kind
  return (envelope === 'complete' || envelope === 'absent') && readHeadersOnce(p, arm)
}

/**
 * A request whose only undecided part is its query (a repeated key, a second `?`) was still answered once: the response is
 * a whole `ok` on its own status, media type and body, and the body repeats no JSON key.
 */
function answeredOkDespiteQuery({ view }: SealedWindow, { ref }: SealedArm): boolean {
  const operation = view.decodedOperation(ref)
  if (operation.ok) return false
  const isQueryUndecided =
    operation.reason === 'query_duplicate_key' || operation.reason === 'query_second_question_mark'
  const walked = view.walkPayload(ref, 'response', '')
  const hasTwoReadings = walked.kind === 'unwalked' && walked.fact.kind === 'contradicted'
  const [body, type] = [
    view.rawBodyText(ref, 'response'),
    view.wireHeaders(ref, 'response', 'content-type'),
  ]
  if (!isQueryUndecided || hasTwoReadings || 'kind' in body || 'kind' in type) return false
  const responseHeaders = Object.fromEntries(type.map(v => ['content-type', view.read(v)]))
  const step = { status: view.read(view.status(ref)), method: 'GET', responseHeaders }
  return outcomeIsWholeOk(foldTranscriptEntryOutcome({ step: { ...step, body: view.read(body) } }))
}

/** A whole, readable sealed `2xx` `ok` (never a `207` / `208` or a partial envelope; a complete body; each read header
 * observed once). */
export function wholeOkRead(p: SealedWindow, arm: SealedArm): boolean {
  const o = foldSealedOutcome(p.view, arm.ref)
  const isWholeOk =
    o.kind === 'ok'
      ? o.payload !== 'partial' && outcomeIsWholeOk(o.outcome)
      : o.kind === 'unsealed' && answeredOkDespiteQuery(p, arm)
  if (!isWholeOk) return false
  if (p.view.envelope(arm.ref).kind !== 'complete') return false
  return readHeadersOnce(p, arm)
}

/** `arm` is a whole read that `polarity` reads as still gone. */
function goneUnder<A extends SealedArm>(
  p: SealedWindow,
  arm: A,
  polarity: LaterGonePolarity<A>,
): boolean {
  switch (polarity.kind) {
    case 'wire_not_found_only':
      return wholeOnWire(p, arm, 'not_found')
    case 'whole_ok_gone':
      return wholeOnWire(p, arm, 'not_found') || (wholeOkRead(p, arm) && polarity.stillGone(arm))
    case 'wire_unauthenticated_only':
      return wholeOnWire(p, arm, 'unauthenticated') && polarity.stillGone(arm)
    default:
      throw new TypeError(`unhandled gone polarity: ${String(polarity satisfies never)}`)
  }
}

/**
 * The polarity a deletion `target` itself carries (`recall-de00face97`): `whole_ok_gone` only when it is a whole `2xx`,
 * `wire_unauthenticated_only` only when it is a whole wire `401`. Any other target (a wire `404` / `410`, an envelope
 * not-found) admits only a later wire `404` / `410`, whatever the caller.
 */
function carriedPolarity<A extends SealedArm>(c: DeleteHeldClaim<A>): LaterGonePolarity<A> {
  const { polarity, target } = c
  switch (polarity.kind) {
    case 'wire_not_found_only':
      return polarity
    case 'whole_ok_gone':
      return wholeOkRead(c, target) ? polarity : WIRE_NOT_FOUND_ONLY
    case 'wire_unauthenticated_only':
      return wholeOnWire(c, target, 'unauthenticated') ? polarity : WIRE_NOT_FOUND_ONLY
    default:
      throw new TypeError(`unhandled gone polarity: ${String(polarity satisfies never)}`)
  }
}

/**
 * What the deletion ended, so which later owner reads it must hold on: the readback's own object, or the owner's whole
 * session (c60-aadc08342f), which every target of its origin shows alive. `otherTargetExcused` names a later exchange on
 * another target that says nothing of that session; the readback's own target is never excused through it.
 */
type DeleteHeldScope<X> =
  | { readonly kind: 'target_object' }
  | { readonly kind: 'whole_session'; readonly otherTargetExcused: (later: X) => boolean }
export const TARGET_OBJECT = Object.freeze({ kind: 'target_object' } as const)

/** One credited deletion over any sealed arms, and the caller's readings of the window around it. */
export interface DeleteHeldClaim<A extends SealedArm> {
  readonly view: EvidenceView
  /** Every sealed exchange of the round, whatever its order. */
  readonly window: readonly A[]
  /** The cited owner readback that is gone. */
  readonly target: A
  readonly owner: A
  readonly polarity: LaterGonePolarity<A>
  readonly scope: DeleteHeldScope<A>
  /** Host custody proves `later` is no owner read. */
  readonly neverOwnerRead: (later: A) => boolean
  /** An accepted re-creation provably before `later` explains whatever it serves. */
  readonly windowEnded: (later: A) => boolean
}

type FactDeletion = readonly [
  window: FactEvidenceProjection,
  target: CustodyArm,
  owner: CustodyArm,
  polarity?: LaterGonePolarity,
  windowEnded?: (later: CustodyArm) => boolean,
]

/** The claim of a fact projection (`null`: a foreign target or owner, or a fact the seal refused). */
function factClaim(...args: FactDeletion): DeleteHeldClaim<CustodyArm> | null {
  const [p, target, owner, polarity = WIRE_NOT_FOUND_ONLY, windowEnded = () => false] = args
  if (!p.owns(target) || !p.owns(owner)) return null
  const window = p.facts.flatMap(fact => p.arm(fact) ?? [])
  if (window.length !== p.facts.length) return null
  return {
    view: p.view,
    window,
    target,
    owner,
    polarity:
      polarity.kind === 'wire_not_found_only'
        ? polarity
        : { kind: polarity.kind, stillGone: later => polarity.stillGone(later.fact) },
    scope: TARGET_OBJECT,
    neverOwnerRead: later => credentialFreeDenial(p, owner, later),
    windowEnded,
  }
}

/** `later`, on another target than the deletion's, is out of `c`'s scope. */
function outOfScope<A extends SealedArm>(c: DeleteHeldClaim<A>, later: A): boolean {
  switch (c.scope.kind) {
    case 'target_object':
      return true
    case 'whole_session':
      return !mayRelate(c, ORIGIN_AXIS, c.target, later)
    default:
      throw new TypeError(`unhandled delete scope: ${String(c.scope satisfies never)}`)
  }
}

/**
 * The deletion `target` (the cited owner readback) witnessed holds across `window` (every sealed exchange of the round):
 * each window exchange not surely before `target` that may read `target`'s object as `owner`'s principal still reads it
 * gone under the polarity `target` carries ({@link carriedPolarity}). `false` on any other later served, denied,
 * redirected, unreadable or truncated such read, and on any window fact the seal refused (it may be that read). A read
 * `windowEnded` admits says nothing of this deletion ({@link transcriptDeleteHeld}). A `whole_session` deletion must hold
 * on every other target of the origin too, bar the exchanges its scope excuses.
 */
export function deleteHeld<A extends SealedArm>(
  ...args: readonly [claim: DeleteHeldClaim<A>] | FactDeletion
): boolean {
  if (args.length !== 1) {
    const claim = factClaim(...args)
    return claim !== null && deleteHeld(claim)
  }
  const [c] = args
  const polarity = carriedPolarity(c)
  return c.window.every(later => {
    if (later.ref === c.target.ref || c.view.order(later.ref, c.target.ref) === 'before')
      return true
    const sameTarget = mayRelate(c, TARGET_AXIS, c.target, later)
    if (!sameTarget && outOfScope(c, later)) return true
    if (!mayRelate(c, OWNER_AXIS, c.owner, later)) return true
    if (c.neverOwnerRead(later) || c.windowEnded(later) || goneUnder(c, later, polarity))
      return true
    return !sameTarget && c.scope.kind === 'whole_session' && c.scope.otherTargetExcused(later)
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

/** The protocol-state oracles' deletion claim over one whole round. */
export interface ProtocolStateDeleteHeldClaim<X extends ProtocolStateSealExchange> {
  /** The cited owner readback that is gone; its reader is the owner. */
  readonly readback: X
  /** Every exchange of the round, the readback included, one record per id. */
  readonly transcript: readonly X[]
  readonly scope: DeleteHeldScope<X>
  readonly neverOwnerRead: (later: X) => boolean
  /** `later` still shows what a whole `2xx` readback was credited on (the object reads null). */
  readonly stillShown: (later: X) => boolean
  /** `x` carries the readback's own session: the one a wire `401` readback credits as deleted. */
  readonly sameSession: (x: X) => boolean
  /** `x` is an accepted write that provably names the readback's object (credit polarity). */
  readonly writesTarget: (x: X) => boolean
  /** One of the `recreations` committed and ended the window before `later` was sent. */
  readonly endedBefore: (later: X, recreations: readonly X[]) => boolean
}

const PROTOCOL_STATE_EPOCH = Object.freeze({ id: 'protocol-state-delete-held' })

/**
 * {@link deleteHeld} over protocol-state arms sealed into one view (`false` when the seal refuses it, a repeated id
 * included, or any arm of it: fail closed). A later read must read gone as the readback itself did: a wire `404` / `410`,
 * a wire `401` of the same session, or a whole `2xx` reading null; a wire `401` readback must itself be whole. Only an
 * accepted `PUT` / `POST` re-creates the object (a partial update shows it lived), and never one the deleted session
 * itself sent: its acceptance shows the session alive.
 */
export function protocolStateDeleteHeld<X extends ProtocolStateSealExchange>(
  c: ProtocolStateDeleteHeldClaim<X>,
): boolean {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: PROTOCOL_STATE_EPOCH,
      custody: 'legacy_host_window',
      exchanges: c.transcript,
    })
  } catch (err) {
    if (err instanceof TypeError) return false
    throw err
  }
  const { scope } = c
  const window = c.transcript.flatMap(exchange => {
    const ref = view.ref(exchange.exchangeId)
    return 'kind' in ref ? [] : [{ ref, exchange }]
  })
  const target = window.find(arm => arm.exchange.exchangeId === c.readback.exchangeId)
  if (target === undefined || window.length !== c.transcript.length) return false
  const sessionGone = wholeOnWire({ view }, target, 'unauthenticated')
  // pmr-a3ce1294d3db: a wire `401` readback that is cut or repeats a read header shows no deleted session.
  if (!sessionGone && wireOutcomeIs({ view }, target, 'unauthenticated')) return false
  const recreations = c.transcript.filter(
    x =>
      (x.method === 'PUT' || x.method === 'POST') &&
      !(sessionGone && c.sameSession(x)) &&
      c.writesTarget(x),
  )
  return deleteHeld({
    view,
    window,
    target,
    owner: target,
    polarity: sessionGone
      ? { kind: 'wire_unauthenticated_only', stillGone: later => c.sameSession(later.exchange) }
      : { kind: 'whole_ok_gone', stillGone: later => c.stillShown(later.exchange) },
    scope:
      scope.kind === 'target_object'
        ? scope
        : {
            kind: scope.kind,
            otherTargetExcused: later => scope.otherTargetExcused(later.exchange),
          },
    neverOwnerRead: later => c.neverOwnerRead(later.exchange),
    windowEnded: later => c.endedBefore(later.exchange, recreations),
  })
}
