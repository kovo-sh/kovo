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
 * `bind()` arrives in S3, so this module imports nothing from `support/evidence-binding.ts`.
 */
import type {
  Attested,
  AttestedExchangeRef,
  Claimed,
  ExhaustiveWalkProof,
  RegisteredWireCheck,
} from '../../../shared/brands.ts'
import { hostOrderOf, precedes, type WindowArm } from '../support/host-window.ts'
import {
  assessDecodedValue,
  EvidenceViewForeignRefError,
  type ContradictedFact,
  type ContradictedRejectSuffix,
  type EvidenceView,
  type HostOrderRelation,
  type HostWindow,
  type SealInputExchange,
  type UnobservedFact,
  type UnobservedRejectSuffix,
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
type Placed = { readonly kind: 'exchange'; readonly x: SealInputExchange; readonly arm: WindowArm }
type Slot =
  | Placed
  | { readonly kind: 'value'; readonly value: unknown }
  | { readonly kind: 'proof' }

const unobserved = (suffix: UnobservedRejectSuffix): UnobservedFact => ({
  kind: 'unobserved',
  suffix,
})
const contradicted = (suffix: ContradictedRejectSuffix): ContradictedFact => ({
  kind: 'contradicted',
  suffix,
})

function sealView(exchanges: readonly SealInputExchange[], custody: Custody): EvidenceView {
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
    })
    byId.set(x.exchangeId, ref)
  }
  const attest = <T>(value: T): Attested<T> => {
    const att = Object.freeze({}) as Attested<T>
    slots.set(att, { kind: 'value', value })
    return att
  }
  const placed = (handle: AttestedExchangeRef, operation: string): Placed => {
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
  }
  return Object.freeze(view) as EvidenceView
}

/** Seals live host custody: every order/window question needs same-epoch host stamps. */
export function sealLiveEvidenceView(exchanges: readonly SealInputExchange[]): EvidenceView {
  return sealView(exchanges, 'live')
}

/**
 * Test-only minter for offline corpus snapshots (untimed transcripts keep host-window's seq-only fallback). The
 * brand registry restricts it: no `src/**` or `scripts/**` file outside this one may reference it.
 */
export function sealOfflineSnapshotForTests(exchanges: readonly SealInputExchange[]): EvidenceView {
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
