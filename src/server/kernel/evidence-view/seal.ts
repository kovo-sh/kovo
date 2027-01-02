/**
 * C60 EvidenceView seal (Wave 0, slice S1a): the sole owner and minter of every EvidenceView brand
 * (`scripts/brand-registry.json`). Pure, sync, zero-I/O. All ownership state is closure-scoped per sealed view.
 *
 * Ownership is identity, never structure: each view keeps a private `WeakMap` of the handles it minted. A handle from
 * another view, a spread clone (`{ ...att }`) or a forged object makes `read` (and every other method) throw
 * `EvidenceViewForeignRefError`. Order and windows go only through `kernel/support/host-window.ts`. Under live
 * custody, a missing stamp or a cross-epoch pair is `unordered` / `unplaced`, never ordered by `seq` alone. Claims stay
 * in value-less `Claimed<T>` boxes: they can veto, or be corroborated against an attested wire value by a seal-minted
 * `RegisteredWireCheck`. A corroborated claim credits the wire value, never the claim.
 * `bind()` (S3a) judges each dimension on sealed wire facts through the same leaf helpers `bindEvidence` delegates to,
 * folded by `support/evidence-binding-types.ts`. It never imports `support/evidence-binding.ts` (and so never reaches
 * the `composite-terminal.ts` cycle behind it).
 * S1d: the production adapters (`LiveSealSource`: witnessed wire exchanges, fact-graph exchanges, hydratable transcript
 * entries) and the request-plane accessors live here because this is the one module that may read raw custody
 * fields. A body kept only pre-parsed stays `pre_parsed_lossy` (never re-serialized into wire text), as does a body
 * with a digest-only leaf (`observedRequest`: its stand-in spelling is never read as wire text; recorded bytes are).
 */
import { createHash } from 'node:crypto'
import type {
  Attested,
  AttestedExchangeRef,
  BoundEvidenceBrand,
  Claimed,
  ExhaustiveWalkProof,
  RegisteredWireCheck,
} from '../../../shared/brands.ts'
import { observedCustodyText } from '../../core/http/body-observation.ts'
import { decodeRequestArgsMeta } from '../../protocol/operation-args.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import type { HostWireAuthCustody } from '../../core/ports/kernel-host-ports.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import {
  isHostVerifiedExchangeWitness,
  normalizeHttpOrigin,
} from '../support/host-exchange-witness.ts'
import {
  foldEvidenceBinding,
  evidenceBindingRejectSuffix,
  type EvidenceBindingDimension,
  type EvidenceUnboundReason,
  type SealedWireAuthCustody,
} from '../support/evidence-binding-types.ts'
import { hostOrderOf, precedes, type WindowArm } from '../support/host-window.ts'
import { repeatsJsonKey, stableCanonicalJson } from '../support/json-leaves.ts'
import {
  isObservedOperation,
  operationsAgree,
  requestOperation,
} from '../support/observed-operation.ts'
import {
  credentialAtomContrast,
  credentialHeaderEntries,
  credentialValueAtoms,
  nonCredHeadersMatch,
  type CredentialAtomContrast,
  type HeaderPlane,
} from '../support/request-credentials.ts'
import { exactResourceKey } from '../support/resource-identity.ts'
import { foldStatus, outcomeIsOk, outcomeIsRedirect } from '../../protocol/wire-outcome.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import {
  assessDecodedValue,
  EvidenceViewForeignRefError,
  type BoundEvidence,
  type ContradictedFact,
  type ContradictedRejectSuffix,
  type DecodeContradiction,
  type DecodedRequestValue,
  type DecodeUnobservedReason,
  type EvidenceMiss,
  type EvidenceView,
  type HostOrderRelation,
  type HostWindow,
  type LiveSealSource,
  type OutcomeOracleSealExchange,
  type PreParsedLossyBody,
  type ProtocolStateSealExchange,
  type SealCustody,
  type SealInput,
  type SealInputCarriedExchange,
  type SealInputRequest,
  type SealInputWireCarrier,
  type TimelineEpoch,
  type UnobservedFact,
  type UnobservedRejectSuffix,
  type ViewBindOptions,
  type WalkCredit,
  type WalkPresence,
  type WindowPlacement,
  type WireBody,
  type WireHeaderLines,
  type WirePlane,
  type WireScalar,
} from './types.ts'
import {
  assessEnvelopeCompleteness,
  contentBody,
  frameResponseWireBody,
  isRevalidationCandidate,
  headerValues,
  revalidatedBody,
  type ResponseFrame,
  decodeRawWireJson,
  isUnnarrowedArgs as isStructuredValue,
  parseQueryMultiMap,
  parseQueryPairs,
  walkPayload,
} from './wire-completeness.ts'
import { deltaReason, type DeltaCustody } from './delta.ts'
import { sealEvidenceEventView } from './event-seal.ts'
import type { EventBodyDecode, EventRequestCustody } from './event-types.ts'
import {
  frozenData,
  frozenHeaders,
  frozenWireAuthCustody,
  witnessedEnvelopeError,
  type WireHeadersLike,
  type WitnessedWireExchange,
} from './wire-leaf-primitives.ts'
import {
  custodyTextRead,
  decodeWireBodyCustody,
  type WireBodyCustody,
} from './wire-body-custody.ts'

/** Production custody modes (`SealCustody`), or `offline_snapshot`: untimed corpus transcripts (tests only). */
type Custody = SealCustody | 'offline_snapshot'
/** The one folded request header record (`headerRecord`) of a sealed request; read it only past `headerPlaneUnread`. */
type FoldedHeaders = Readonly<Record<string, string>>
type SealedRequest = Omit<SealInputRequest, 'headers'> & {
  readonly headers: FoldedHeaders
  /** The request's own header lines (`null` = never recorded); a carrier's lines win over them. */
  readonly lines: WireHeaderLines | null
}
type Placed = {
  readonly kind: 'exchange'
  readonly x: SealInput
  readonly arm: WindowArm
  /** The sealed request (`null` = response-only exchange: every request dimension is unobserved). */
  readonly req: SealedRequest | null
  /** The recorded multi-value header planes (`null` = no carrier: only the request header record is known). */
  readonly wire: SealInputWireCarrier | null
  /** C104a W0-A1: sealed broker wire-auth custody (only the fact-graph adapter carries it; `null` = unattested). */
  readonly auth: SealedWireAuthCustody
}
type Slot =
  | Placed
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'proof' }
  | {
      readonly kind: 'walk'
      /** What the minting walk settled (`null` = unwalked, with its fact). */
      readonly settled: 'present' | 'absent' | null
      readonly fact: UnobservedFact | ContradictedFact | null
    }
  | { readonly kind: 'bound' }

const unobserved = (suffix: UnobservedRejectSuffix): UnobservedFact => ({
  kind: 'unobserved',
  suffix,
})
const contradicted = (suffix: ContradictedRejectSuffix): ContradictedFact => ({
  kind: 'contradicted',
  suffix,
})
const isUnobservedFact = (c: object): c is UnobservedFact =>
  Reflect.get(c, 'kind') === 'unobserved' && typeof Reflect.get(c, 'suffix') === 'string'

/** Same normalized http(s) origin: unparseable is unobserved, a different origin contradicts. */
function originReason(a: SealedRequest, b: SealedRequest): EvidenceUnboundReason | null {
  const [oa, ob] = [normalizeHttpOrigin(a.origin), normalizeHttpOrigin(b.origin)]
  if (oa === null || ob === null) return 'unobserved_fact'
  return oa === ob ? null : 'origin_mismatch'
}

const isLossy = (body: SealInputRequest['body']): body is PreParsedLossyBody =>
  typeof body === 'object' && body !== null
const wireText = (body: SealInputRequest['body']): string | undefined =>
  typeof body === 'string' ? body : undefined

/** Custody recorded no request header plane: no header-reading dimension or decode may treat it as empty. */
const headersUnrecorded = (p: Placed): boolean =>
  p.req !== null && headerLinesOf(p, 'request') === null
/**
 * The recorded request plane repeats a (case-insensitive) header name. Joined lines are indistinguishable from one
 * line holding the joined text, and servers pick one copy (first-wins `Authorization`, `; `-joined `cookie`), so no
 * principal or request plane binds over it.
 */
function repeatsHeaderName(p: Placed): boolean {
  const lines = headerLinesOf(p, 'request') ?? []
  return new Set(lines.map(([n]) => n.trim().toLowerCase())).size !== lines.length
}
/**
 * QA 55351bc6b n7: no single reading of the request header plane (unrecorded, or a repeated name the seal joined), so
 * every header-reading site (dimensions, operation decode, sealed event, impact target) fails closed on it.
 */
const headerPlaneUnread = (p: Placed): boolean => headersUnrecorded(p) || repeatsHeaderName(p)

const codecOperation = (x: SealInput, r: SealedRequest) =>
  requestOperation({
    origin: r.origin,
    method: r.method,
    pathAndQuery: x.target,
    requestHeaders: r.headers,
    requestBody: wireText(r.body),
  })

/** Request custody of one sealed event: absent, lossy and header-unrecorded requests are never empty ones. */
const eventRequestCustody = (p: Placed): EventRequestCustody =>
  p.req === null
    ? 'absent'
    : isLossy(p.req.body)
      ? 'pre_parsed_lossy'
      : headerPlaneUnread(p)
        ? 'headers_unrecorded'
        : 'recorded'
/** Raw-wire JSON decode of a response body for its sealed event (only a provably complete envelope decodes). */
function eventBodyDecode(body: WireBody): EventBodyDecode {
  if (assessEnvelopeCompleteness(body).kind !== 'complete') return { kind: 'incomplete' }
  const folded = assessDecodedValue(decodeRawWireJson(body))
  return folded.kind === 'decoded'
    ? { kind: 'decoded', value: folded.value }
    : { kind: 'undecodable' }
}

const headerPlane = (r: SealedRequest): HeaderPlane => ({
  requestHeaders: r.headers,
  attestedAuthHeaders: r.attestedAuthHeaders,
})
const bindingStep = (x: SealInput, r: SealedRequest): BindingStep => ({
  method: r.method,
  pathAndQuery: x.target,
  status: x.status,
  actor: { handle: null },
  requestHeaders: r.headers,
  ...(typeof r.body === 'string' ? { requestBody: r.body } : {}),
})

/** First unbound reason of one request-side dimension between two sealed, requested exchanges (`null` = bound). */
function requestDimensionReason(
  dimension: Exclude<EvidenceBindingDimension, 'delta'>,
  claim: Placed & { readonly req: SealedRequest },
  cite: Placed & { readonly req: SealedRequest },
): EvidenceUnboundReason | null {
  // R3-05: every dimension but `origin` reads the request headers; an unrecorded plane is not an empty one.
  if (dimension !== 'origin' && (headerPlaneUnread(claim) || headerPlaneUnread(cite)))
    return 'unobserved_fact'
  switch (dimension) {
    case 'origin':
      return originReason(claim.req, cite.req)
    case 'object': {
      // A lossy body cannot show the object a body-addressed (GraphQL / RPC) request names.
      if (isLossy(claim.req.body) || isLossy(cite.req.body)) return 'unobserved_fact'
      // The same concrete object on the same origin: an equal path on another origin is another object.
      const origin = originReason(claim.req, cite.req)
      if (origin !== null) return origin === 'unobserved_fact' ? origin : 'object_not_exact'
      const same = sameImpactTarget(bindingStep(claim.x, claim.req), bindingStep(cite.x, cite.req))
      return same ? null : 'object_not_exact'
    }
    case 'operation': {
      if (isLossy(claim.req.body) || isLossy(cite.req.body)) return 'unobserved_fact'
      const [a, b] = [codecOperation(claim.x, claim.req), codecOperation(cite.x, cite.req)]
      if (!isObservedOperation(a) || !isObservedOperation(b)) return 'unobserved_fact'
      return operationsAgree(a, b) ? null : 'operation_mismatch'
    }
    case 'principal': {
      if (claim.auth !== null || cite.auth !== null)
        return atomPrincipalReason(claim.auth, cite.auth)
      const [a, b] = [claim.req, cite.req].map(r => credentialHeaderEntries(headerPlane(r)))
      if (!a?.length || !b?.length) return 'anonymous_principal'
      // c60-3c0b727695: atoms, not serialized headers (`session=abc` vs `session=abc; theme=dark` is no contrast).
      return CONTRAST_REASON[
        credentialAtomContrast(credentialValueAtoms(a), credentialValueAtoms(b))
      ]
    }
    case 'persona':
      return personaReason(claim.auth, cite.auth)
    case 'requestPlane':
      return nonCredHeadersMatch(headerPlane(claim.req), headerPlane(cite.req))
        ? null
        : 'request_plane_mismatch'
    default:
      return assertNeverDimension(dimension)
  }
}

type AttestedAuth = Readonly<HostWireAuthCustody>
/**
 * The credential atoms one wire carried: canonical (carrier, name, HMAC) keys over value HMACs. A repeated
 * `(carrier, name)` (e.g. two `Cookie` pairs of the same name) fails closed (`null`): servers pick first-wins or
 * last-wins, so the orderless key set never binds or contradicts it.
 */
function custodyAtoms(c: AttestedAuth) {
  const seen = new Set<string>()
  const atoms = []
  for (const x of c.wireCredentialAtoms) {
    const slot = JSON.stringify([x.carrier, x.name])
    if (seen.has(slot)) return null
    seen.add(slot)
    atoms.push({
      key: JSON.stringify([x.carrier, x.name, x.valueHmac]),
      values: [x.valueHmac],
      opaque: false,
    })
  }
  return atoms
}
/** Both principal arms read one atom contrast: only a no-shared-value contrast is a different principal. */
const CONTRAST_REASON: Readonly<Record<CredentialAtomContrast, EvidenceUnboundReason | null>> = {
  same: null,
  disjoint: 'principal_mismatch',
  shared_value: 'unobserved_fact',
  unobserved: 'unobserved_fact',
}
/**
 * C104a W0-A1 principal over broker custody (`HostWireAuthCustody`): equal credential atom sets bind; wires sharing
 * no credential value HMAC (under any carrier or name) contradict. Mixed attested / unattested custody, a
 * liveness-ablation hop (the broker withheld a persona atom, so its principal is deliberately degraded), or wires
 * sharing any value HMAC without equal atom sets (a rotating CSRF / load-balancer cookie, one wire also carrying the
 * other's credential, or the same credential re-carried under another cookie name, header or query carrier) are
 * unobserved, never a contrast that a `neg_control` principal leaf would credit.
 */
function atomPrincipalReason(
  a: SealedWireAuthCustody,
  b: SealedWireAuthCustody,
): EvidenceUnboundReason | null {
  if (a === null || b === null) return 'unobserved_fact'
  if (a.livenessAblatedAtomHmac !== null || b.livenessAblatedAtomHmac !== null)
    return 'unobserved_fact'
  if (a.wireCredentialAtoms.length === 0 || b.wireCredentialAtoms.length === 0)
    return 'anonymous_principal'
  // pmr-59b34e222d6f p0-2: the carrier/name key never separates principals; one shared credential value is one credential.
  return CONTRAST_REASON[credentialAtomContrast(custodyAtoms(a), custodyAtoms(b))]
}
/** Every request atom is one the broker's persona vault contributed (no jar-only or caller-minted atom rode along). */
const vaultOnlyWire = (c: AttestedAuth, atomHmacs: readonly string[]): boolean =>
  c.wireCredentialAtoms.every(x => atomHmacs.includes(x.valueHmac))
/**
 * C104a W0-A1 persona axis over the broker `HostPersonaBinding`: both sides `persona` with only vault-contributed
 * atoms on the wire and the same handle bind; different handles contradict. Unattested custody, an `unbound` hop
 * (anonymous, caller-minted or jar-only: no persona attested) or a wire carrying non-vault atoms (which credential
 * authenticated is unattested, so a raw cookie injected under a persona handle never binds) is unobserved.
 */
function personaReason(
  a: SealedWireAuthCustody,
  b: SealedWireAuthCustody,
): EvidenceUnboundReason | null {
  const [pa, pb] = [a?.hostPersonaBinding, b?.hostPersonaBinding]
  if (a === null || b === null || pa?.kind !== 'persona' || pb?.kind !== 'persona')
    return 'unobserved_fact'
  if (!vaultOnlyWire(a, pa.atomHmacs) || !vaultOnlyWire(b, pb.atomHmacs)) return 'unobserved_fact'
  return pa.personaHandle === pb.personaHandle ? null : 'persona_mismatch'
}

function assertNeverDimension(d: never): never {
  throw new TypeError(`unknown evidence binding dimension ${JSON.stringify(d)}`)
}

type Requested = Placed & { readonly req: SealedRequest }
const requested = (p: Placed): p is Requested => p.req !== null
/** The delta baseline is the readback's own read: same origin, principal and request header plane. */
const SAME_READ = ['origin', 'principal', 'requestPlane'] as const

const decodeFailure = <R extends DecodeUnobservedReason | DecodeContradiction>(
  reason: R,
): { readonly ok: false; readonly source: 'raw_wire'; readonly reason: R } =>
  Object.freeze({ ok: false, source: 'raw_wire', reason })
const LOSSY_DECODE = Object.freeze({
  ok: false,
  source: 'pre_parsed_lossy',
  reason: 'pre_parsed_lossy',
} as const)
/** Raw wire text as a complete-by-construction body (a request body the host recorded as sent). */
const sentBody = (text: string): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: Buffer.byteLength(text, 'utf8'),
  declaredBytes: null,
  captureTruncated: false,
})

/** Decoded query pairs of a request-target in wire order; an undecodable part or a second `?` never decodes. */
function decodeQueryPairs(
  target: string,
): DecodedRequestValue<readonly (readonly [string, string])[]> {
  const parsed = parseQueryPairs(target)
  if (parsed.kind === 'undecodable') return decodeFailure('query_undecodable')
  if (parsed.secondQuestionMark) return decodeFailure('query_second_question_mark')
  return { ok: true, source: 'raw_wire', value: parsed.pairs }
}

/** The request's observed protocol operation, decoded only from raw wire custody (see `EvidenceView`). */
function decodeRequestOperation(p: Placed): DecodedRequestValue<DecodedRequest> {
  if (p.req === null) return decodeFailure('request_absent')
  if (isLossy(p.req.body)) return LOSSY_DECODE
  if (headersUnrecorded(p)) return decodeFailure('headers_unrecorded')
  // A joined repeated header (e.g. two `Content-Type` lines) is not the one copy the server parsed.
  if (repeatsHeaderName(p)) return decodeFailure('operation_undecodable')
  const query = decodeQueryPairs(p.x.target)
  if (!query.ok) return query
  if (new Set(query.value.map(([key]) => key)).size !== query.value.length)
    return decodeFailure('query_duplicate_key')
  if (repeatsJsonKey(p.req.body)) return decodeFailure('json_duplicate_key')
  // `requestOperation` is also `null` when a multipart part or query value repeats a JSON key.
  const op = codecOperation(p.x, p.req)
  if (op === null) return decodeFailure('operation_undecodable')
  if (!isObservedOperation(op)) return decodeFailure('operation_opaque')
  // R3-05: the args must decode as the fact-graph `decodeSucceeded` gate reads them. A content-coded, unframed
  // (non-record JSON, opaque media type) or ambiguous (repeated / query-shadowing form key) body is never narrowed.
  const argsIn = {
    origin: p.req.origin,
    method: p.req.method,
    path: p.x.target,
    headers: p.req.headers,
    body: wireText(p.req.body),
  }
  if (!decodeRequestArgsMeta(argsIn, op).decodeSucceeded)
    return decodeFailure('operation_undecodable')
  return { ok: true, source: 'raw_wire', value: op }
}

/** One plane's raw-wire JSON; a body that repeats a key is contradicted (`json_duplicate_key`), never a fold. */
function planeJson(p: Placed, plane: WirePlane): DecodedRequestValue<unknown> {
  let body: WireBody = p.x.responseBody
  if (plane === 'request') {
    if (p.req === null) return decodeFailure('request_absent')
    if (isLossy(p.req.body)) return LOSSY_DECODE
    if (p.req.body === null) return decodeFailure('envelope_absent')
    body = sentBody(p.req.body)
  }
  return decodeRawWireJson(body)
}

/** The recorded header lines of one plane (`null` = never recorded). */
function headerLinesOf(p: Placed, plane: WirePlane): WireHeaderLines | null {
  if (p.wire !== null) return plane === 'request' ? p.wire.requestHeaders : p.wire.responseHeaders
  return plane === 'request' && p.req !== null ? p.req.lines : null
}

function sealView(
  sealed: readonly SealInput[],
  custody: Custody,
  excluded: ReadonlyMap<string, UnobservedRejectSuffix>,
  auth: ReadonlyMap<string, SealedWireAuthCustody>,
): EvidenceView {
  const exchanges = inheritRevalidatedContent(sealed, custody)
  const slots = new WeakMap<object, Slot>()
  const byId = new Map<string, AttestedExchangeRef>()
  for (const x of exchanges) {
    if (
      x.exchangeId === '' ||
      byId.has(x.exchangeId) ||
      excluded.has(x.exchangeId) ||
      !Number.isSafeInteger(x.seq)
    ) {
      throw new TypeError(
        `EvidenceView seal: empty, duplicate or unsequenced exchange id "${x.exchangeId}"`,
      )
    }
    const ref = Object.freeze({}) as AttestedExchangeRef
    slots.set(ref, {
      kind: 'exchange',
      x,
      arm: windowArm(x),
      req: 'request' in x ? observedRequest(x.request) : null,
      wire: 'wire' in x ? x.wire : null,
      auth: auth.get(x.exchangeId) ?? null,
    })
    byId.set(x.exchangeId, ref)
  }
  const attest = <T>(value: T): Attested<T> => {
    const att = Object.freeze({}) as Attested<T>
    slots.set(att, { kind: 'value', value })
    return att
  }
  const placed = (handle: object, operation: string): Placed => {
    const slot = slots.get(handle)
    if (slot?.kind !== 'exchange') throw new EvidenceViewForeignRefError(operation)
    return slot
  }
  const orderable = (arms: readonly Placed[]): boolean => orderableArms(custody, arms)
  const read = <T>(att: Attested<T>): T => {
    const slot = slots.get(att)
    if (slot?.kind !== 'value') throw new EvidenceViewForeignRefError('read')
    return slot.value as T
  }
  const order = (a: AttestedExchangeRef, b: AttestedExchangeRef): HostOrderRelation => {
    const pa = placed(a, 'order')
    const pb = placed(b, 'order')
    if (!orderable([pa, pb])) return 'unordered'
    if (precedes(pa.arm, pb.arm)) return 'before'
    return precedes(pb.arm, pa.arm) ? 'after' : 'concurrent'
  }
  const placeIn = (handle: AttestedExchangeRef, window: HostWindow): WindowPlacement => {
    const x = placed(handle, 'placeIn')
    const open = window.open === null ? null : placed(window.open, 'placeIn')
    const close = window.close === null ? null : placed(window.close, 'placeIn')
    if (!orderable([x, ...(open ? [open] : []), ...(close ? [close] : [])])) return 'unplaced'
    if (open && precedes(x.arm, open.arm)) return 'before'
    if (close && precedes(close.arm, x.arm)) return 'after'
    const afterOpen = open === null || precedes(open.arm, x.arm)
    const beforeClose = close === null || precedes(x.arm, close.arm)
    return afterOpen && beforeClose ? 'inside' : 'overlapping'
  }
  // C95 K2-W0-A: the delta dimension judges sealed events (`delta.ts`) the seal decodes from its own raw custody.
  const eventOf = sealEvidenceEventView<Placed>({
    canonical: stableCanonicalJson,
    admit: p => {
      const [request, outcome] = [eventRequestCustody(p), foldStatus(p.x.status)]
      const op = request === 'recorded' && p.req !== null ? codecOperation(p.x, p.req) : null
      const status = outcomeIsOk(outcome)
        ? 'ok'
        : outcomeIsRedirect(outcome)
          ? 'redirect'
          : 'not_ok'
      const responseHeaders = p.wire === null ? null : p.wire.responseHeaders
      const body = eventBodyDecode(contentBody(p.x.responseBody))
      return {
        request,
        operation: op,
        resourceKey: exactResourceKey({ pathAndQuery: p.x.target }),
        status,
        body,
        responseHeaders,
      }
    },
  }).eventOf
  const both = (a: Placed, b: Placed, f: (a: Requested, b: Requested) => boolean) =>
    requested(a) && requested(b) && f(a, b)
  const deltaCustody: DeltaCustody<Placed> = Object.freeze({
    event: eventOf,
    precedes: (a: Placed, b: Placed) => orderable([a, b]) && precedes(a.arm, b.arm),
    sameImpactTarget: (a: Placed, b: Placed) =>
      both(
        a,
        b,
        (x, y) =>
          !headerPlaneUnread(x) &&
          !headerPlaneUnread(y) &&
          sameImpactTarget(bindingStep(x.x, x.req), bindingStep(y.x, y.req)),
      ),
    sameRead: (a: Placed, b: Placed) =>
      both(a, b, (x, y) => SAME_READ.every(d => requestDimensionReason(d, x, y) === null)),
    sameOrigin: (a: Placed, b: Placed) => both(a, b, (x, y) => originReason(x.req, y.req) === null),
  })
  const bind = <const D extends EvidenceBindingDimension>(
    claimRef: AttestedExchangeRef,
    citation: AttestedExchangeRef | UnobservedFact | Claimed<unknown>,
    dimensions: readonly D[],
    opts: ViewBindOptions,
  ): BoundEvidence<D> | EvidenceMiss => {
    const claim = placed(claimRef, 'bind')
    const base = opts.baseline === null ? null : placed(opts.baseline, 'bind')
    const miss = (
      fact: UnobservedFact | ContradictedFact,
      dimension: EvidenceBindingDimension | null = null,
    ): EvidenceMiss => Object.freeze({ kind: 'miss', dimension, fact })
    if (!slots.has(citation)) {
      if (Object.hasOwn(citation, CLAIM_SLOT)) return miss(unobserved('claim_uncorroborated'))
      if (isUnobservedFact(citation)) return miss(unobserved(citation.suffix))
      throw new EvidenceViewForeignRefError('bind')
    }
    const cite = placed(citation, 'bind')
    if (cite === claim) return miss(unobserved('citation_is_claim'))
    const binding = foldEvidenceBinding(
      dimensions.map(dimension => ({
        dimension,
        reason:
          dimension === 'delta'
            ? deltaReason(deltaCustody, { claim, cite, base, churn: { kind: 'unobserved' } })
            : requested(claim) && requested(cite)
              ? requestDimensionReason(dimension, claim, cite)
              : 'unobserved_fact',
      })),
    )
    if (!binding.bound) {
      const fact =
        binding.kind === 'contradicted'
          ? contradicted(evidenceBindingRejectSuffix(binding))
          : unobserved(evidenceBindingRejectSuffix(binding))
      return miss(fact, 'dimension' in binding ? binding.dimension : null)
    }
    const bound = Object.freeze({}) as BoundEvidenceBrand<D>
    slots.set(bound, { kind: 'bound' })
    return bound
  }
  /** Freezes a walk result and records what it settled, so the folds read the minting walk, never the object. */
  const mintWalk = <T extends WireScalar>(walk: WalkPresence<T>): WalkPresence<T> => {
    const frozen = Object.freeze(walk)
    const fact = frozen.kind === 'unwalked' ? Object.freeze(frozen.fact) : null
    slots.set(frozen, {
      kind: 'walk',
      settled: frozen.kind === 'unwalked' ? null : frozen.kind,
      fact,
    })
    return frozen
  }
  const walkValue = <T extends WireScalar>(value: unknown, needle: T): WalkPresence<T> => {
    const walked = walkPayload(value, needle)
    if (walked.kind === 'found')
      return mintWalk({ kind: 'present', needle, path: Object.freeze([...walked.path]) })
    if (walked.kind === 'ceiling')
      return mintWalk({ kind: 'unwalked', fact: unobserved('walk_ceiling') })
    const proof = Object.freeze({}) as ExhaustiveWalkProof
    slots.set(proof, { kind: 'proof' })
    return mintWalk({ kind: 'absent', needle, proof })
  }
  /**
   * R3-05: a fold reads only a walk result this view minted (identity, never structure), so a hand-built, edited,
   * re-labelled (proof reused under another needle) or foreign walk throws.
   */
  const mintedWalk = (walk: object, operation: string) => {
    const slot = slots.get(walk)
    if (slot?.kind !== 'walk') throw new EvidenceViewForeignRefError(operation)
    return slot
  }
  const request = {
    decodedOperation: (handle: AttestedExchangeRef) =>
      decodeRequestOperation(placed(handle, 'decodedOperation')),
    queryPairs: (handle: AttestedExchangeRef) =>
      decodeQueryPairs(placed(handle, 'queryPairs').x.target),
    wireHeaders: (handle: AttestedExchangeRef, plane: WirePlane, name: string) => {
      const p = placed(handle, 'wireHeaders')
      const lines = headerLinesOf(p, plane)
      if (lines === null)
        return unobserved(
          plane === 'request' && p.req === null ? 'request_absent' : 'headers_unrecorded',
        )
      const want = name.trim().toLowerCase()
      // DJ-RCP S0 (CE-21): a cut `Set-Cookie` plane is a partial reading: no line of it is attested.
      if (
        plane === 'response' &&
        want === 'set-cookie' &&
        p.wire?.responseSetCookieTruncated === true
      )
        return unobserved('header_truncated')
      return Object.freeze(
        lines.filter(([n]) => n.trim().toLowerCase() === want).map(([, v]) => attest(v)),
      )
    },
    walkPayload: <T extends WireScalar>(
      handle: AttestedExchangeRef,
      plane: WirePlane,
      needle: T,
    ): WalkPresence<T> => {
      const folded = assessDecodedValue(planeJson(placed(handle, 'walkPayload'), plane))
      return folded.kind === 'decoded'
        ? walkValue(folded.value, needle)
        : mintWalk<T>({ kind: 'unwalked', fact: folded })
    },
    foldWalkForCredit: <T extends WireScalar>(
      walk: WalkPresence<T>,
      expect: 'present' | 'absent',
    ): WalkCredit => {
      const { settled, fact } = mintedWalk(walk, 'foldWalkForCredit')
      if (settled === null) return fact ?? unobserved('walk_ceiling')
      return settled === expect ? { credited: true } : contradicted('walk_presence_mismatch')
    },
    foldWalkForVeto: <T extends WireScalar>(
      walk: WalkPresence<T>,
      vetoOn: 'present' | 'absent',
    ): boolean => {
      const { settled } = mintedWalk(walk, 'foldWalkForVeto')
      return settled === null || settled === vetoOn
    },
    // R3-05: a body the view cannot show whole is an explicit fact, never a `null` a caller could read as "no marker".
    rawBodyText: (
      handle: AttestedExchangeRef,
      plane: WirePlane,
    ): Attested<string> | UnobservedFact => {
      const p = placed(handle, 'rawBodyText')
      if (plane === 'request') {
        if (p.req === null) return unobserved('request_absent')
        if (isLossy(p.req.body)) return unobserved('pre_parsed_lossy')
        return p.req.body === null ? unobserved('envelope_absent') : attest(p.req.body)
      }
      const body = contentBody(p.x.responseBody)
      if (body.kind !== 'raw_wire')
        return unobserved(body.kind === 'absent' ? 'envelope_absent' : 'pre_parsed_lossy')
      return assessEnvelopeCompleteness(body).kind === 'complete'
        ? attest(body.text)
        : unobserved('envelope_truncated')
    },
    isUnnarrowedArgs: (handle: AttestedExchangeRef): boolean => {
      const decoded = decodeRequestOperation(placed(handle, 'isUnnarrowedArgs'))
      return !decoded.ok || Object.values(decoded.value.args).some(isStructuredValue)
    },
  }
  const view = {
    ref: (exchangeId: string): AttestedExchangeRef | UnobservedFact =>
      byId.get(exchangeId) ?? unobserved(excluded.get(exchangeId) ?? 'exchange_not_in_view'),
    owns: (handle: object): boolean => slots.has(handle),
    read,
    order,
    placeIn,
    status: (handle: AttestedExchangeRef): Attested<number> =>
      attest(placed(handle, 'status').x.status),
    query: (handle: AttestedExchangeRef) => {
      const parsed = parseQueryMultiMap(placed(handle, 'query').x.target)
      if (parsed.kind === 'undecodable') return unobserved('query_undecodable')
      if (parsed.secondQuestionMark) return contradicted('query_second_question_mark')
      const single = new Map<string, string>()
      for (const [key, values] of parsed.multi) {
        if (values.length !== 1 || values[0] === undefined)
          return contradicted('query_duplicate_key')
        single.set(key, values[0])
      }
      return attest<ReadonlyMap<string, string>>(single)
    },
    envelope: (handle: AttestedExchangeRef) =>
      assessEnvelopeCompleteness(placed(handle, 'envelope').x.responseBody),
    responseJson: (
      handle: AttestedExchangeRef,
    ): Attested<unknown> | UnobservedFact | ContradictedFact => {
      const folded = assessDecodedValue(
        decodeRawWireJson(placed(handle, 'responseJson').x.responseBody),
      )
      return folded.kind === 'decoded' ? attest(folded.value) : folded
    },
    walk: <T extends WireScalar>(payload: Attested<unknown>, needle: T): WalkPresence<T> =>
      walkValue(read(payload), needle),
    ...request,
    bind,
  }
  return Object.freeze(view) as EvidenceView
}

const windowArm = (x: SealInput): WindowArm => ({
  seq: x.seq,
  hostOrder: hostOrderOf(x.sent, x.done),
})
type OrderArm = Pick<Placed, 'x' | 'arm'>
/**
 * Same-epoch arms only. Live custody needs every arm stamped; legacy host-window custody needs all or none stamped
 * (a partially stamped comparison is unordered); offline snapshots keep host-window's own seq fallback.
 */
function orderableArms(custody: Custody, arms: readonly OrderArm[]): boolean {
  if (!arms.every(p => p.x.epoch.id === arms[0]?.x.epoch.id)) return false
  const stamped = arms.filter(p => p.arm.hostOrder !== null).length
  // R3-05: a malformed stamp (one side only, `sent >= done`) is still a stamp, never a licence for the seq fallback.
  const unstamped = arms.filter(p => p.x.sent === null && p.x.done === null).length
  switch (custody) {
    case 'live_custody':
      return stamped === arms.length
    case 'legacy_host_window':
      return unstamped === arms.length || stamped === arms.length
    case 'offline_snapshot':
      return true
    default:
      return assertNeverCustody(custody)
  }
}

const sameEpochTarget = (x: SealInputCarriedExchange, y: SealInput): boolean =>
  y.epoch.id === x.epoch.id &&
  y.target === x.target &&
  (!('request' in y) || y.request.origin === x.request.origin)

/** Request headers that steer caches and conditions (RFC 9110 10.1.3, 13.1; RFC 9111 5.2, 5.4), never the content. */
// @syntactic-regex: wire-grammar RFC 9110 §10.1.3 / §13.1, RFC 9111 §5.2 / §5.4 — cache and conditional request fields
const REVALIDATION_NEUTRAL: ReadonlySet<string> = new Set([
  'cache-control',
  'pragma',
  'referer',
  'if-none-match',
  'if-modified-since',
  'if-match',
  'if-unmodified-since',
  'if-range',
])
/**
 * `a` and `b` ask for the same representation: equal non-credential request headers apart from the
 * {@link REVALIDATION_NEUTRAL} ones, and equal values of `accept-encoding` and of every header either reply names in `Vary`.
 */
function sameSelection(a: SealInputCarriedExchange, b: SealInputCarriedExchange): boolean {
  const varied = new Set(
    [a, b].flatMap(e =>
      headerValues(e.wire.responseHeaders, 'vary').flatMap(v =>
        v.split(',').map(n => n.trim().toLowerCase()),
      ),
    ),
  )
  const plane = (e: SealInputCarriedExchange) => {
    const lines = (e.wire.requestHeaders ?? []).filter(([n]) => {
      const name = n.trim().toLowerCase()
      return varied.has(name) || !REVALIDATION_NEUTRAL.has(name)
    })
    const names = new Set(lines.map(([n]) => n.trim().toLowerCase()))
    // A repeated header is two readings: it compares equal to nothing.
    if (e.wire.requestHeaders === null || names.size !== lines.length) return null
    return {
      requestHeaders: Object.fromEntries(lines),
      attestedAuthHeaders: e.request.attestedAuthHeaders,
    }
  }
  const [pa, pb] = [plane(a), plane(b)]
  const values = (e: SealInputCarriedExchange, name: string): string =>
    JSON.stringify(headerValues(e.wire.requestHeaders, name))
  return (
    pa !== null &&
    pb !== null &&
    nonCredHeadersMatch(pa, pb) &&
    [...varied, 'accept-encoding'].every(name => values(a, name) === values(b, name))
  )
}

/**
 * Resolves every `304` frame's issuer over the sealed exchanges (raw custody reads stay inside the seal): the one
 * candidate that surely completed before the `304` was sent and after every other such candidate. The `304` stays blind
 * when candidates are unordered, or when any same-target exchange (a concurrent `403`, a write) is not surely before or
 * after it under the view's own custody (a malformed or missing stamp never falls back to `seq`), unless that exchange
 * is the same read served the very `200` body the `304` would inherit.
 */
function inheritRevalidatedContent(
  sealed: readonly SealInput[],
  custody: Custody,
): readonly SealInput[] {
  const arms = sealed.map(x => ({ x, arm: windowArm(x) }))
  const before = (a: OrderArm, b: OrderArm): boolean =>
    orderableArms(custody, [a, b]) && precedes(a.arm, b.arm)
  return arms.map(at => {
    const { x } = at
    if (!('wire' in x) || x.responseBody.kind !== 'framed_no_content') return x
    const peers = arms.filter(y => y !== at && sameEpochTarget(x, y.x))
    const earlier = peers.flatMap(y =>
      'wire' in y.x && isRevalidationCandidate(x, y.x) && before(y, at)
        ? [{ x: y.x, arm: y.arm }]
        : [],
    )
    const latest = earlier.find(c => earlier.every(d => d === c || before(d, c)))?.x
    /** The frame inheriting `y`'s whole `200` body, and that body's text; `null` when the `304` does not match it. */
    const inheritFrom = (y: SealInput) => {
      if (!('wire' in y) || !sameSelection(x, y) || y.responseBody.kind !== 'raw_wire') return null
      const body = revalidatedBody(x.responseBody, x, { exchange: y, body: y.responseBody })
      return body === x.responseBody ? null : { body, text: y.responseBody.text }
    }
    const issued = latest === undefined ? null : inheritFrom(latest)
    const confounds = (y: OrderArm): boolean =>
      !before(y, at) && !before(at, y) && inheritFrom(y.x)?.text !== issued?.text
    return issued === null || peers.some(confounds) ? x : { ...x, responseBody: issued.body }
  })
}

function assertNeverCustody(c: never): never {
  throw new TypeError(`unknown evidence view custody ${JSON.stringify(c)}`)
}

/** Exchanges a source adapter admits, plus the cited ids it left out and why (each resolves to that fact). */
interface Admitted {
  readonly inputs: readonly SealInput[]
  readonly excluded: ReadonlyMap<string, UnobservedRejectSuffix>
  /** C104a W0-A1: sealed wire-auth custody per admitted exchange id (absent = unattested). */
  readonly auth: ReadonlyMap<string, SealedWireAuthCustody>
}
const NO_AUTH: ReadonlyMap<string, SealedWireAuthCustody> = new Map()

const isHeaderLines = (h: SealInputRequest['headers'] | undefined): h is WireHeaderLines =>
  Array.isArray(h)
/**
 * Header lines of a recorded header record: one line per string value, a multi-value entry expanded in recorded order.
 * A non-string value makes the whole plane unrecorded (`null`), never a silently dropped line.
 */
function headerLines(headers: SealInputRequest['headers'] | undefined): WireHeaderLines | null {
  if (isHeaderLines(headers)) return headers
  if (headers === null || headers === undefined || typeof headers !== 'object') return null
  const lines: (readonly [string, string])[] = []
  for (const [name, value] of Object.entries(headers)) {
    const values: readonly unknown[] = Array.isArray(value) ? value : [value]
    for (const one of values) {
      if (one === null || one === undefined) continue
      if (typeof one !== 'string') return null
      lines.push(Object.freeze([name, one] as const))
    }
  }
  return Object.freeze(lines)
}

/**
 * The request header record `bind()` reads: every value of one case-insensitive name joined in recorded order (RFC 9110
 * 5.3), so `X-Mode` and `x-mode` never fold last-wins into one value.
 */
function headerRecord(lines: WireHeaderLines | null): FoldedHeaders {
  const joined = new Map<string, string[]>()
  for (const [raw, value] of lines ?? []) {
    const name = raw.trim().toLowerCase()
    joined.set(name, [...(joined.get(name) ?? []), value])
  }
  return Object.freeze(Object.fromEntries([...joined].map(([n, vs]) => [n, vs.join(', ')])))
}

/** Re-exported for snapshot tooling that rebuilds a `raw_wire` body from a recorded header record. */
export { declaredBodyBytes } from './wire-completeness.ts'

/** The final-hop frame of one recorded exchange: its sealed request line and both recorded header planes. */
const frameOf = (
  method: string,
  status: number,
  target: string,
  requestHeaders: WireHeaderLines | null,
  responseHeaders: WireHeaderLines | null,
): ResponseFrame => ({ method, status, target, requestHeaders, responseHeaders })

/**
 * DJ-RCP S0: the witnessed, fact-graph and hydratable sources carry no per-line `Set-Cookie` cut record (only the
 * host-fact adapter, `host-fact-evidence-view.ts`, and protocol-state arms do), so their `set-cookie` lines read as
 * recorded.
 */
const SOURCE_RECORDS_NO_SET_COOKIE_CUT = false
/**
 * pmr-fad132589de5: a protocol-state arm's `Set-Cookie` plane may be cut: one raw line was, or some header value was (the
 * joined multi-line `Set-Cookie` is one). A plain outcome arm records neither.
 */
const setCookieCutOf = (ex: OutcomeOracleSealExchange | ProtocolStateSealExchange): boolean =>
  ('responseSetCookieHeaderTruncated' in ex && ex.responseSetCookieHeaderTruncated === true) ||
  ('responseHeaderTruncated' in ex && ex.responseHeaderTruncated === true)

const LOSSY_BODY = Object.freeze({ kind: 'pre_parsed_lossy' } as const)
/** Unreachable after `witnessedExchangeError` admitted the exchange; reads as lossy (fail closed) if it ever is. */
const LOSSY_CUSTODY: WireBodyCustody = Object.freeze({ kind: 'withheld', text: null })

/**
 * The one response custody framing (both adapters): a lossy decode or malformed custody never frames as wire text.
 * R3-05: it frames as a cut, text-less body (unobservable), never `pre_parsed_lossy`: veto readers scan a lossy body's
 * `responseJson` record beside an empty text, and binary custody has no record, so held bytes carrying a canary would
 * read as an observed body without it.
 */
function custodyResponseBody(custody: WireBodyCustody | null, frame: ResponseFrame) {
  const read = custodyTextRead(custody ?? LOSSY_CUSTODY)
  if (read.kind === 'lossy') return frameResponseWireBody('', null, frame, true)
  const text = read.kind === 'text' ? read.text : null
  return frameResponseWireBody(text, null, frame, read.kind === 'text' && read.cut)
}

/**
 * c60-9eb05ce9a4: the request as the host observed it. A sealed body text holding any digest-only leaf
 * (`observedCustodyText`: bytes the host hashed but never read) seals as `pre_parsed_lossy`, so no reader of this view
 * (raw text, decode, walk, operation / object binding, event custody) ever reads its stand-in spelling as wire text.
 * Host-recorded bytes (raw archive bytes with NUL bytes, a transfer-encoded part) are the recorded wire: observed.
 */
function observedRequest(r: SealInputRequest): SealedRequest {
  const lines = headerLines(r.headers)
  const standIn = typeof r.body === 'string' && observedCustodyText(r.body) === null
  return { ...r, lines, headers: headerRecord(lines), body: standIn ? LOSSY_BODY : r.body }
}

/** A recorded request body: raw text, a pre-parsed-only record (lossy, never re-serialized), or none sent. */
const recordedRequestBody = (
  text: unknown,
  preParsed: unknown,
): string | null | PreParsedLossyBody =>
  typeof text === 'string'
    ? text
    : preParsed === undefined || preParsed === null
      ? null
      : LOSSY_BODY

/** The cited id of a witnessed exchange that failed validation (`null` when not even that is readable). */
function witnessedId(ex: unknown): string | null {
  const witness: unknown =
    typeof ex === 'object' && ex !== null ? Reflect.get(ex, 'hostWitness') : null
  const id: unknown =
    typeof witness === 'object' && witness !== null
      ? Reflect.get(witness, 'signedExchangeId')
      : null
  return typeof id === 'string' && id !== '' ? id : null
}

const SEALED_DIGEST: unique symbol = Symbol('kovo.kernel.sealedWireExchangeDigest')
const sealDigest = (e: WitnessedWireExchange): string =>
  createHash('sha256')
    .update(
      JSON.stringify([
        e.hostWitness.signedExchangeId,
        e.hostWitness.verifiedBy,
        e.seq,
        e.origin,
        e.method,
        e.path,
        e.status,
        e.principal,
        e.credentialFingerprint ?? null,
        e.requestHeaders ?? null,
        e.requestBody ?? null,
        e.responseHeaders ?? null,
        e.responseBody ?? null,
        // Positional tail exists only with binary custody: custody-free digests stay byte-identical.
        ...(e.responseBodyBase64 === undefined && e.responseBodyTruncated === undefined
          ? []
          : [['binary_custody', e.responseBodyBase64 ?? null, e.responseBodyTruncated ?? null]]),
        ...(e.sentOrder === undefined && e.doneOrder === undefined
          ? []
          : [['host_order', e.sentOrder ?? null, e.doneOrder ?? null]]),
        // Positional tail only with broker wire-auth custody (HMAC atoms): custody-free digests stay byte-identical.
        ...(e.wireAuthCustody === undefined ? [] : [['wire_auth_custody', e.wireAuthCustody]]),
      ]),
    )
    .digest('hex')

/**
 * Host seal (BH6-C23): frozen data-only copy + Symbol-keyed SHA-256 of every field; spread / mutated / JSON copies never
 * validate. Lives in the seal (C60-FINAL-WIRE-LEAVES): the digest reads every raw custody field.
 */
export function sealWitnessedWireExchange(ex: WitnessedWireExchange): WitnessedWireExchange {
  const copy: WitnessedWireExchange = {
    ...ex,
    requestHeaders: frozenHeaders(ex.requestHeaders),
    responseHeaders: frozenHeaders(ex.responseHeaders),
    ...(ex.wireAuthCustody === undefined
      ? {}
      : { wireAuthCustody: frozenWireAuthCustody(ex.wireAuthCustody) }),
  }
  Object.defineProperty(copy, SEALED_DIGEST, { value: sealDigest(copy) })
  return Object.freeze(copy)
}
function sealError(e: WitnessedWireExchange): boolean {
  if (!frozenData(e, 5)) return true // depth 5: exchange > custody plane > custody > atoms > atom
  try {
    return Reflect.get(e, SEALED_DIGEST) !== sealDigest(e)
  } catch {
    return true
  }
}

/** Structural validation of a witnessed exchange (custody here, envelope shape in the primitives); a reason code or `null`. */
export function witnessedExchangeError(ex: unknown, label: string): string | null {
  if (ex === null || typeof ex !== 'object') return `${label}_missing`
  const e = ex as WitnessedWireExchange
  if (!isHostVerifiedExchangeWitness(e.hostWitness)) return `${label}_not_host_witnessed`
  if (sealError(e)) return `${label}_not_sealed`
  if (!Number.isSafeInteger(e.seq) || e.seq < 0) return `${label}_invalid_seq`
  const envelope = witnessedEnvelopeError(e, label)
  if (envelope !== null) return envelope
  return witnessedBodyCustody(e) === null ? `${label}_invalid_binary_custody` : null
}

/** The one reader of a witnessed exchange's body custody fields; `null` when the recorded custody is malformed. */
export const witnessedBodyCustody = (e: WitnessedWireExchange): WireBodyCustody | null =>
  decodeWireBodyCustody(e.responseBody, e.responseBodyBase64, e.responseBodyTruncated)

/**
 * `WitnessedWireExchange` adapter: only host-witnessed, host-sealed exchanges (`witnessedExchangeError`) with a
 * response status are admitted, cited by `hostWitness.signedExchangeId`. Stamps are `sentOrder` / `doneOrder` as the
 * prove host recorded them. Body custody frames through `custodyTextRead`: complete bytes serve their recorded text
 * only when it re-encodes to exactly those bytes (else lossy), and the view never decodes bytes into new text.
 */
function admitWitnessedExchanges(
  epoch: TimelineEpoch,
  exchanges: readonly WitnessedWireExchange[],
): Admitted {
  const inputs: SealInput[] = []
  const excluded = new Map<string, UnobservedRejectSuffix>()
  for (const ex of exchanges) {
    const error = witnessedExchangeError(ex, 'exchange')
    if (error !== null || ex.status === null) {
      const id = witnessedId(ex)
      if (id !== null) excluded.set(id, error === null ? 'envelope_absent' : 'exchange_unsealable')
      continue
    }
    const requestHeaders = headerLines(ex.requestHeaders)
    const responseHeaders = headerLines(ex.responseHeaders)
    inputs.push({
      exchangeId: ex.hostWitness.signedExchangeId,
      epoch,
      seq: ex.seq,
      sent: ex.sentOrder ?? null,
      done: ex.doneOrder ?? null,
      target: ex.path,
      status: ex.status,
      responseBody: custodyResponseBody(
        witnessedBodyCustody(ex),
        frameOf(ex.method, ex.status, ex.path, requestHeaders, responseHeaders),
      ),
      request: {
        origin: ex.origin,
        method: ex.method,
        headers: requestHeaders,
        attestedAuthHeaders: [],
        body: recordedRequestBody(ex.requestBody, null),
      },
      wire: {
        requestHeaders,
        responseHeaders,
        responseSetCookieTruncated: SOURCE_RECORDS_NO_SET_COOKIE_CUT,
      },
    })
  }
  return { inputs, excluded, auth: NO_AUTH }
}

/** Not a stamp value, and not `null` either: `hostOrderOf` refuses it and `orderable` never counts it unstamped. */
const MALFORMED_STAMP = Number.NaN
/** L9-02: a fact's stamps, its `malformed` custody kept distinct from `unstamped` (never the completion-seq fallback). */
const factStampsOf = (f: FactExchange): readonly [number | null, number | null] => {
  if (f.hostOrderStamp === 'malformed') return [MALFORMED_STAMP, MALFORMED_STAMP]
  return f.hostOrder === null ? [null, null] : [f.hostOrder.sent, f.hostOrder.done]
}

/** `FactExchange` adapter: validated host order, raw bodies first, pre-parsed lossy, `responseBinary` via custody. */
function admitFactExchanges(
  epochOf: (f: FactExchange) => TimelineEpoch,
  exchanges: readonly FactExchange[],
): Admitted {
  const inputs: SealInput[] = []
  const excluded = new Map<string, UnobservedRejectSuffix>()
  const auth = new Map(exchanges.map(f => [f.exchangeId, f.wireAuthCustody] as const))
  for (const f of exchanges) {
    if (f.status === null) {
      excluded.set(f.exchangeId, 'envelope_absent')
      continue
    }
    const requestHeaders = f.hasRecordedRequestPlane ? headerLines(f.requestHeaders) : null
    const [sent, done] = factStampsOf(f)
    const responseHeaders = headerLines(f.responseHeaders)
    const frame = frameOf(f.method, f.status, f.pathAndQuery, requestHeaders, responseHeaders)
    const bin = f.responseBinary
    inputs.push({
      exchangeId: f.exchangeId,
      epoch: epochOf(f),
      seq: f.seq,
      sent,
      done,
      target: f.pathAndQuery,
      status: f.status,
      responseBody: bin
        ? custodyResponseBody(
            decodeWireBodyCustody(f.responseBody, bin.bodyBase64, bin.truncated),
            frame,
          )
        : frameResponseWireBody(f.responseBody, f.responseJson, frame, false),
      request: {
        origin: f.origin,
        method: f.method,
        headers: requestHeaders,
        attestedAuthHeaders: f.attestedAuthHeaders,
        body: recordedRequestBody(f.requestBody, f.requestJson),
      },
      wire: {
        requestHeaders,
        responseHeaders,
        responseSetCookieTruncated: SOURCE_RECORDS_NO_SET_COOKIE_CUT,
      },
    })
  }
  return { inputs, excluded, auth }
}

/**
 * The request body of a transcript entry: the unfolded wire text (`step.requestBody`, BH67), a pre-parsed-only
 * `requestJson` (lossy), or a body recorded only in the host carrier: absent when the carrier frames none, else lossy.
 */
function hydratableRequestBody(e: HydratableEntry): string | null | PreParsedLossyBody {
  const text: unknown = Reflect.get(e.step, 'requestBody')
  const body = recordedRequestBody(text, e.step.requestJson)
  if (body !== null || e.carrierText === undefined) return body
  const carried = stepRequestBody({
    carrierText: e.carrierText,
    step: { requestHeaders: e.step.requestHeaders ?? null },
  })
  return carried === '' ? null : LOSSY_BODY
}

/**
 * `HydratableEntry` adapter (transcripts carry no host order stamps, so only `legacy_host_window` custody orders them).
 * The target is the recorded `pathAndQuery` only: a route template is not the wire target, so an entry without one
 * (or without a sequence number) is left out as unsealable.
 */
function admitHydratableEntries(
  epoch: TimelineEpoch,
  entries: readonly HydratableEntry[],
): Admitted {
  const inputs: SealInput[] = []
  const excluded = new Map<string, UnobservedRejectSuffix>()
  for (const e of entries) {
    const { step } = e
    if (e.seq === undefined || typeof step.pathAndQuery !== 'string' || step.pathAndQuery === '') {
      excluded.set(e.exchangeId, 'exchange_unsealable')
      continue
    }
    if (step.status === null) {
      excluded.set(e.exchangeId, 'envelope_absent')
      continue
    }
    const requestHeaders = headerLines(step.requestHeaders)
    const responseHeaders = headerLines(step.responseHeaders)
    inputs.push({
      exchangeId: e.exchangeId,
      epoch,
      seq: e.seq,
      sent: null,
      done: null,
      target: step.pathAndQuery,
      status: step.status,
      responseBody: frameResponseWireBody(
        step.body,
        step.json,
        frameOf(step.method, step.status, step.pathAndQuery, requestHeaders, responseHeaders),
        false,
      ),
      request: {
        origin: e.origin ?? '',
        method: step.method,
        headers: requestHeaders,
        attestedAuthHeaders: [],
        body: hydratableRequestBody(e),
      },
      wire: {
        requestHeaders,
        responseHeaders,
        responseSetCookieTruncated: SOURCE_RECORDS_NO_SET_COOKIE_CUT,
      },
    })
  }
  return { inputs, excluded, auth: NO_AUTH }
}

/**
 * Text of one outcome-oracle plane: the raw text, else a pre-parsed-only record (a string record is raw text, any other
 * record its JSON encoding: it decodes to exactly the value the record holds, never more), else `undefined` (none).
 * `toOutcomeOracleExchange` derives every record from the raw text, so production arms always seal raw text.
 */
function outcomeText(text: unknown, record: unknown): string | PreParsedLossyBody | undefined {
  if (typeof text === 'string') return text
  if (record === undefined || record === null || typeof record === 'string')
    return record ?? undefined
  try {
    const encoded = JSON.stringify(record)
    return typeof encoded === 'string' ? encoded : LOSSY_BODY
  } catch (err) {
    if (err instanceof TypeError) return LOSSY_BODY // a cyclic / BigInt record has no wire text
    throw err
  }
}

/**
 * `OutcomeOracleSealExchange` / `ProtocolStateSealExchange` adapter. Outcome arms carry no host order stamps
 * (`legacy_host_window` keeps the completion-seq order); protocol-state arms pass their `[sentOrder, doneOrder]` stamps
 * through unvalidated, so `hostOrderOf` judges them (a half-stamped or malformed arm is `unordered` / `unplaced`). The
 * record has no separate carrier, so an omitted header record is no headers sent; a non-string header value leaves the
 * plane unrecorded. Unsequenced exchanges are unsealable, a missing status is an absent envelope.
 */
function admitOutcomeOracleExchanges(
  epoch: TimelineEpoch,
  exchanges: readonly (OutcomeOracleSealExchange | ProtocolStateSealExchange)[],
  stamped: boolean,
): Admitted {
  const inputs: SealInput[] = []
  const excluded = new Map<string, UnobservedRejectSuffix>()
  const lines = (h: OutcomeOracleSealExchange['requestHeaders']) =>
    h === undefined || h === null ? Object.freeze([]) : headerLines(h)
  for (const ex of exchanges) {
    if (!Number.isSafeInteger(ex.seq) || typeof ex.status !== 'number') {
      excluded.set(
        ex.exchangeId,
        typeof ex.status === 'number' ? 'exchange_unsealable' : 'envelope_absent',
      )
      continue
    }
    const [requestHeaders, responseHeaders] = [lines(ex.requestHeaders), lines(ex.responseHeaders)]
    const response = outcomeText(ex.responseBody, ex.responseJson)
    // C60: a non-string request body slot is a pre-parsed record, re-encoded exactly like `requestJson`.
    const request = outcomeText(ex.requestBody, ex.requestJson ?? ex.requestBody)
    inputs.push({
      exchangeId: ex.exchangeId,
      epoch,
      seq: ex.seq,
      sent: stamped && 'sentOrder' in ex ? (ex.sentOrder ?? null) : null,
      done: stamped && 'doneOrder' in ex ? (ex.doneOrder ?? null) : null,
      target: ex.pathAndQuery,
      status: ex.status,
      responseBody:
        typeof response === 'string'
          ? frameResponseWireBody(
              response,
              null,
              frameOf(ex.method, ex.status, ex.pathAndQuery, requestHeaders, responseHeaders),
              false,
            )
          : (response ?? { kind: 'absent' }),
      request: {
        origin: ex.origin ?? '',
        method: ex.method,
        headers: requestHeaders,
        attestedAuthHeaders: [],
        body: request ?? null,
      },
      wire: {
        requestHeaders,
        responseHeaders,
        responseSetCookieTruncated: setCookieCutOf(ex),
      },
    })
  }
  return { inputs, excluded, auth: NO_AUTH }
}

function admitSource(source: LiveSealSource): Admitted {
  switch (source.kind) {
    case 'witnessed_exchanges':
      return admitWitnessedExchanges(source.epoch, source.exchanges)
    case 'fact_exchanges':
      return admitFactExchanges(() => source.epoch, source.exchanges)
    case 'run_fact_exchanges': {
      // W1.7: an unstamped prior-run exchange's `seq` is off the run timeline (its own epoch, never compared).
      const { epoch, priorRunExchangeIds: prior } = source
      return admitFactExchanges(
        f =>
          f.hostOrderStamp !== 'stamped' && prior.has(f.exchangeId)
            ? { id: `prior-run:${f.exchangeId}` }
            : epoch,
        source.exchanges,
      )
    }
    case 'hydratable_entries':
      return admitHydratableEntries(source.epoch, source.entries)
    case 'outcome_oracle_exchanges':
      return admitOutcomeOracleExchanges(source.epoch, source.exchanges, false)
    case 'protocol_state_arms':
      return admitOutcomeOracleExchanges(source.epoch, source.exchanges, true)
    default:
      return assertNeverSource(source)
  }
}

function assertNeverSource(s: never): never {
  throw new TypeError(`unknown evidence view seal source ${JSON.stringify(s)}`)
}

/**
 * Seals production host custody. Pre-built `SealInput`s use `live_custody` (every order/window question needs
 * same-epoch host stamps); a `LiveSealSource` adapts witnessed / fact-graph / transcript exchanges under its declared
 * custody (see `SealCustody`).
 */
export function sealLiveEvidenceView(source: readonly SealInput[] | LiveSealSource): EvidenceView {
  if (!('kind' in source)) return sealView(source, 'live_custody', new Map(), NO_AUTH)
  const { inputs, excluded, auth } = admitSource(source)
  return sealView(inputs, source.custody, excluded, auth)
}

/**
 * Test-only minter for offline corpus snapshots (untimed transcripts keep host-window's seq-only fallback). The
 * brand registry restricts it: no `src/**` or `scripts/**` file outside this one may reference it.
 */
export function sealOfflineSnapshotForTests(exchanges: readonly SealInput[]): EvidenceView {
  return sealView(exchanges, 'offline_snapshot', new Map(), NO_AUTH)
}

/** Non-throwing ownership fold over every cited handle (the first foreign index, if any). */
export function assessViewOwnership(
  view: EvidenceView,
  handles: readonly (AttestedExchangeRef | Attested<unknown> | ExhaustiveWalkProof)[],
): { readonly kind: 'owned' } | { readonly kind: 'foreign'; readonly index: number } {
  const index = handles.findIndex(handle => !view.owns(handle))
  return index < 0 ? { kind: 'owned' } : { kind: 'foreign', index }
}

/** A veto may stand unless the arm is provably outside the window (`unplaced` keeps the veto: fail closed). */
export function foldPlacementForVeto(placement: WindowPlacement): boolean {
  return placement !== 'before' && placement !== 'after'
}

/** Credit only an arm provably inside its window. */
export function foldPlacementForCredit(
  placement: WindowPlacement,
): { readonly credited: true } | UnobservedFact | ContradictedFact {
  if (placement === 'inside') return { credited: true }
  if (placement === 'before' || placement === 'after') return contradicted('placed_outside_window')
  return unobserved(placement === 'unplaced' ? 'window_unplaced' : 'window_overlap')
}

const CLAIM_SLOT: unique symbol = Symbol('kovo.evidence-view.claimed')
type ClaimBox = { readonly [CLAIM_SLOT]: unknown }

/** Boxes an asserted value. The box is value-less to callers; only this module opens it. */
export function wrapClaim<T>(value: T): Claimed<T> {
  const box: ClaimBox = Object.freeze({ [CLAIM_SLOT]: value })
  return box as Claimed<T> & ClaimBox
}

function openClaim(claimed: Claimed<unknown>, operation: string): unknown {
  if (!Object.hasOwn(claimed, CLAIM_SLOT)) throw new EvidenceViewForeignRefError(operation)
  return Reflect.get(claimed, CLAIM_SLOT)
}

/** The one registered comparator: claim and attested wire value are the same JSON scalar. */
export const EXACT_WIRE_SCALAR = Object.freeze({}) as RegisteredWireCheck<WireScalar>
const WIRE_CHECKS: ReadonlyMap<object, (claimed: unknown, observed: unknown) => boolean> = new Map([
  [EXACT_WIRE_SCALAR, (claimed: unknown, observed: unknown) => claimed === observed],
])

/**
 * Corroborates a claim against an attested wire value. On agreement it returns the attested wire handle itself, so
 * the claim never becomes evidence. A structured (unnarrowed) claim is unobserved; a disagreement is contradicted.
 */
export function corroborateClaim<T>(
  view: EvidenceView,
  claimed: Claimed<T>,
  observed: Attested<T>,
  check: RegisteredWireCheck<T>,
): Attested<T> | UnobservedFact | ContradictedFact {
  const compare = WIRE_CHECKS.get(check)
  if (compare === undefined) throw new EvidenceViewForeignRefError('corroborateClaim')
  const wire = view.read(observed)
  const claim = openClaim(claimed, 'corroborateClaim')
  if (isStructuredValue(claim)) return unobserved('claim_unnarrowed_args')
  return compare(claim, wire) ? observed : contradicted('claim_contradicts_wire')
}

/** An uncorroborated claim can only veto: a present claim is an unobserved fact, an absent one is no veto. */
export function vetoFromClaim(claimed: Claimed<unknown>): UnobservedFact | null {
  const claim = openClaim(claimed, 'vetoFromClaim')
  return claim === null || claim === undefined ? null : unobserved('claim_uncorroborated')
}
