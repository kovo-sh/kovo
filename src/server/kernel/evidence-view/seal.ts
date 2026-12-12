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
 */
import type {
  Attested,
  AttestedExchangeRef,
  BoundEvidenceBrand,
  Claimed,
  ExhaustiveWalkProof,
  RegisteredWireCheck,
} from '../../../shared/brands.ts'
import { sameImpactTarget, type BindingStep } from '../invariants/impact-step-binding.ts'
import { normalizeHttpOrigin } from '../oracles/sca-corroborated-cve.ts'
import {
  foldEvidenceBinding,
  evidenceBindingRejectSuffix,
  type EvidenceBindingDimension,
  type EvidenceUnboundReason,
} from '../support/evidence-binding-types.ts'
import { hostOrderOf, precedes, type WindowArm } from '../support/host-window.ts'
import {
  isObservedOperation,
  operationsAgree,
  requestOperation,
} from '../support/observed-operation.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  type HeaderPlane,
} from '../support/request-credentials.ts'
import { exactResourceKey } from '../support/resource-identity.ts'
import { stableCanonicalJson } from '../support/signed-url-exchange.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import {
  assessDecodedValue,
  EvidenceViewForeignRefError,
  type BoundEvidence,
  type ContradictedFact,
  type ContradictedRejectSuffix,
  type EvidenceMiss,
  type EvidenceView,
  type HostOrderRelation,
  type HostWindow,
  type SealInput,
  type SealInputRequest,
  type UnobservedFact,
  type UnobservedRejectSuffix,
  type ViewBindOptions,
  type WalkPresence,
  type WindowPlacement,
  type WireScalar,
} from './types.ts'
import {
  assessEnvelopeCompleteness,
  decodeRawWireJson,
  isUnnarrowedArgs,
  parseQueryMultiMap,
  walkPayload,
} from './wire-completeness.ts'

/** `live`: host custody (stamps required). `offline_snapshot`: untimed corpus transcripts (tests only). */
type Custody = 'live' | 'offline_snapshot'
type Placed = {
  readonly kind: 'exchange'
  readonly x: SealInput
  readonly arm: WindowArm
  /** The sealed request (`null` = response-only exchange: every request dimension is unobserved). */
  readonly req: SealInputRequest | null
}
type Slot =
  | Placed
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'proof' }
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
function originReason(a: SealInputRequest, b: SealInputRequest): EvidenceUnboundReason | null {
  const [oa, ob] = [normalizeHttpOrigin(a.origin), normalizeHttpOrigin(b.origin)]
  if (oa === null || ob === null) return 'unobserved_fact'
  return oa === ob ? null : 'origin_mismatch'
}

const headerPlane = (r: SealInputRequest): HeaderPlane => ({
  requestHeaders: r.headers,
  attestedAuthHeaders: r.attestedAuthHeaders,
})
const bindingStep = (x: SealInput, r: SealInputRequest): BindingStep => ({
  method: r.method,
  pathAndQuery: x.target,
  status: x.status,
  actor: { handle: null },
  requestHeaders: r.headers,
  ...(r.body === null ? {} : { requestBody: r.body }),
})
const decodedOperation = (x: SealInput, r: SealInputRequest) =>
  requestOperation({
    origin: r.origin,
    method: r.method,
    pathAndQuery: x.target,
    requestHeaders: r.headers,
    requestBody: r.body ?? undefined,
  })

/** First unbound reason of one request-side dimension between two sealed, requested exchanges (`null` = bound). */
function requestDimensionReason(
  dimension: Exclude<EvidenceBindingDimension, 'delta'>,
  claim: Placed & { readonly req: SealInputRequest },
  cite: Placed & { readonly req: SealInputRequest },
): EvidenceUnboundReason | null {
  switch (dimension) {
    case 'origin':
      return originReason(claim.req, cite.req)
    case 'object': {
      // The same concrete object on the same origin: an equal path on another origin is another object.
      const origin = originReason(claim.req, cite.req)
      if (origin !== null) return origin === 'unobserved_fact' ? origin : 'object_not_exact'
      const same = sameImpactTarget(bindingStep(claim.x, claim.req), bindingStep(cite.x, cite.req))
      return same ? null : 'object_not_exact'
    }
    case 'operation': {
      const [a, b] = [decodedOperation(claim.x, claim.req), decodedOperation(cite.x, cite.req)]
      if (!isObservedOperation(a) || !isObservedOperation(b)) return 'unobserved_fact'
      return operationsAgree(a, b) ? null : 'operation_mismatch'
    }
    case 'principal': {
      const [a, b] = [claim.req, cite.req].map(r => credentialHeaderEntries(headerPlane(r)))
      if (!a?.length || !b?.length) return 'anonymous_principal'
      return JSON.stringify(a) === JSON.stringify(b) ? null : 'principal_mismatch'
    }
    case 'requestPlane':
      return nonCredHeadersMatch(headerPlane(claim.req), headerPlane(cite.req))
        ? null
        : 'request_plane_mismatch'
    default:
      return assertNeverDimension(dimension)
  }
}

function assertNeverDimension(d: never): never {
  throw new TypeError(`unknown evidence binding dimension ${JSON.stringify(d)}`)
}

const requested = (p: Placed): p is Placed & { readonly req: SealInputRequest } => p.req !== null

function sealView(exchanges: readonly SealInput[], custody: Custody): EvidenceView {
  const slots = new WeakMap<object, Slot>()
  const byId = new Map<string, AttestedExchangeRef>()
  for (const x of exchanges) {
    if (x.exchangeId === '' || byId.has(x.exchangeId) || !Number.isSafeInteger(x.seq)) {
      throw new TypeError(
        `EvidenceView seal: empty, duplicate or unsequenced exchange id "${x.exchangeId}"`,
      )
    }
    const ref = Object.freeze({}) as AttestedExchangeRef
    slots.set(ref, {
      kind: 'exchange',
      x,
      arm: { seq: x.seq, hostOrder: hostOrderOf(x.sent, x.done) },
      req: 'request' in x ? x.request : null,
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
  /** Live custody orders only fully stamped, same-epoch arms; offline snapshots keep host-window's seq fallback. */
  const orderable = (arms: readonly Placed[]): boolean =>
    arms.every(p => p.x.epoch.id === arms[0]?.x.epoch.id) &&
    (custody === 'offline_snapshot' || arms.every(p => p.arm.hostOrder !== null))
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
  /** Complete raw-wire 2xx JSON payload of a sealed exchange, canonicalized (`null` = unobserved). */
  const okPayload = (p: Placed): string | null => {
    if (!outcomeIsOk(foldStatus(p.x.status))) return null
    if (assessEnvelopeCompleteness(p.x.responseBody).kind !== 'complete') return null
    const folded = assessDecodedValue(decodeRawWireJson(p.x.responseBody))
    return folded.kind === 'decoded' ? stableCanonicalJson(folded.value) : null
  }
  /**
   * `delta`: the citation is a readback strictly after the claim, the baseline the same read strictly before it, on the
   * claim's REST resource (a shared GraphQL / RPC endpoint path never addresses the object), and the two complete 2xx
   * payloads differ. Order is host custody order: unstamped or cross-epoch arms are unobserved. Never a refutation.
   */
  const deltaReason = (
    claim: Placed,
    cite: Placed,
    base: Placed | null,
  ): EvidenceUnboundReason | null => {
    if (base === null || base === cite || base === claim) return 'absent_baseline_delta'
    if (!requested(claim) || !requested(cite) || !requested(base)) return 'unobserved_fact'
    if (!orderable([base, claim]) || !precedes(base.arm, claim.arm)) return 'readback_unbound'
    if (!orderable([claim, cite]) || !precedes(claim.arm, cite.arm)) return 'readback_unbound'
    if (!sameImpactTarget(bindingStep(base.x, base.req), bindingStep(cite.x, cite.req)))
      return 'readback_unbound'
    // R3-05: the baseline is the readback's own read on an earlier clock (same origin, principal and header plane):
    // another persona's, origin's or projection's view of the object differs without any write.
    const sameRead = (['origin', 'principal', 'requestPlane'] as const).every(
      d => requestDimensionReason(d, base, cite) === null,
    )
    if (!sameRead) return 'readback_unbound'
    const [op, rb] = [decodedOperation(claim.x, claim.req), decodedOperation(cite.x, cite.req)]
    if (op?.transport !== 'rest' || rb?.transport !== 'rest') return 'readback_unbound'
    // A repeated write is its own delta: only a read observes the claim's persisted state.
    if (rb.isReadOperation !== true) return 'readback_unbound'
    if (originReason(claim.req, cite.req) !== null) return 'readback_unbound'
    if (
      exactResourceKey({ pathAndQuery: claim.x.target }) !==
      exactResourceKey({ pathAndQuery: cite.x.target })
    )
      return 'readback_unbound'
    const [before, after] = [okPayload(base), okPayload(cite)]
    if (before === null || after === null) return 'unobserved_fact'
    return before === after ? 'absent_baseline_delta' : null
  }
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
            ? deltaReason(claim, cite, base)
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
  const view = {
    ref: (exchangeId: string): AttestedExchangeRef | UnobservedFact =>
      byId.get(exchangeId) ?? unobserved('exchange_not_in_view'),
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
    responseJson: (handle: AttestedExchangeRef): Attested<unknown> | UnobservedFact => {
      const folded = assessDecodedValue(
        decodeRawWireJson(placed(handle, 'responseJson').x.responseBody),
      )
      return folded.kind === 'decoded' ? attest(folded.value) : folded
    },
    walk: <T extends WireScalar>(payload: Attested<unknown>, needle: T): WalkPresence<T> => {
      const walked = walkPayload(read(payload), needle)
      if (walked.kind === 'found') return { kind: 'present', needle, path: walked.path }
      if (walked.kind === 'ceiling') return { kind: 'unwalked', fact: unobserved('walk_ceiling') }
      const proof = Object.freeze({}) as ExhaustiveWalkProof
      slots.set(proof, { kind: 'proof' })
      return { kind: 'absent', needle, proof }
    },
    bind,
  }
  return Object.freeze(view) as EvidenceView
}

/** Seals live host custody: every order/window question needs same-epoch host stamps. */
export function sealLiveEvidenceView(exchanges: readonly SealInput[]): EvidenceView {
  return sealView(exchanges, 'live')
}

/**
 * Test-only minter for offline corpus snapshots (untimed transcripts keep host-window's seq-only fallback). The
 * brand registry restricts it: no `src/**` or `scripts/**` file outside this one may reference it.
 */
export function sealOfflineSnapshotForTests(exchanges: readonly SealInput[]): EvidenceView {
  return sealView(exchanges, 'offline_snapshot')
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
  if (isUnnarrowedArgs(claim)) return unobserved('claim_unnarrowed_args')
  return compare(claim, wire) ? observed : contradicted('claim_contradicts_wire')
}

/** An uncorroborated claim can only veto: a present claim is an unobserved fact, an absent one is no veto. */
export function vetoFromClaim(claimed: Claimed<unknown>): UnobservedFact | null {
  const claim = openClaim(claimed, 'vetoFromClaim')
  return claim === null || claim === undefined ? null : unobserved('claim_uncorroborated')
}
