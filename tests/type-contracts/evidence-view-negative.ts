/**
 * C60 EvidenceView compile-time negative suite (type-only; never executed, never a `node --test` file).
 *
 * Every `@ts-expect-error` below pins a hole the value-less EvidenceView brands close. If one reopens (a ref grows
 * `seq` / `requestJson`, `Attested<T>` grows `.value`, `BoundEvidence` turns covariant, a `Claimed<T>` reads as
 * `T`, a structural object poses as a sealed view, or a `pre_parsed_lossy` decode is `ok: true`), the directive is
 * unused and `tsc` fails with TS2578. Each negative sits beside a positive control, so the suite cannot pass
 * vacuously. `scripts/check-brand-casts.ts` never scans `tests/**`.
 */
import type {
  Attested,
  AttestedExchangeRef,
  Claimed,
  ExhaustiveWalkProof,
  RegisteredWireCheck,
} from '../../src/shared/brands.ts'
import type {
  corroborateClaim,
  EXACT_WIRE_SCALAR,
  vetoFromClaim,
  wrapClaim,
} from '../../src/server/kernel/evidence-view/seal.ts'
import type {
  BoundEvidence,
  DecodedValue,
  EvidenceView,
  WireScalar,
} from '../../src/server/kernel/evidence-view/types.ts'

declare const view: EvidenceView
declare const ref: AttestedExchangeRef
declare const att: Attested<number>
declare const claim: Claimed<WireScalar>
declare const check: typeof EXACT_WIRE_SCALAR
declare const wrap: typeof wrapClaim
declare const corroborate: typeof corroborateClaim
declare const veto: typeof vetoFromClaim

// Refs are opaque: no completion sequence, stamps or raw request plane.
export const orderControl = view.order(ref, ref)
// @ts-expect-error AttestedExchangeRef has no `seq`
export const leakedSeq = ref.seq
// @ts-expect-error AttestedExchangeRef has no `requestJson`
export const leakedRequest = ref.requestJson
// @ts-expect-error AttestedExchangeRef has no host stamps
export const leakedStamp = ref.sent

// Attested<T> is value-less: read it through its view only.
export const readControl: number = view.read(att)
// @ts-expect-error Attested<T> has no `.value`
export const leakedValue = att.value
// @ts-expect-error a spread clone cannot smuggle a substituted value into read()
export const smuggled = view.read({ ...att, value: 7 })
// @ts-expect-error a plain object is not an attested value
export const forgedAttested: Attested<number> = { value: 7 }
// @ts-expect-error a ref is not an attested value
export const refAsValue = view.read(ref)

// BoundEvidence<D> is invariant in D.
declare const boundWide: BoundEvidence<{ readonly probe: AttestedExchangeRef }>
declare const boundNarrow: BoundEvidence<{
  readonly probe: AttestedExchangeRef
  readonly control: AttestedExchangeRef
}>
export const boundControl: BoundEvidence<{ readonly probe: AttestedExchangeRef }> = boundWide
// @ts-expect-error covariant widening: evidence bound with a control never passes as probe-only evidence
export const boundCovariant: BoundEvidence<{ readonly probe: AttestedExchangeRef }> = boundNarrow
// @ts-expect-error contravariant narrowing: probe-only evidence never passes as probe+control evidence
export const boundContravariant: typeof boundNarrow = boundWide

// Claimed<T> is a taint box: never usable as T or as attested evidence.
export const wrapControl: Claimed<string> = wrap('alice')
export const corroborateControl = corroborate(view, claim, att, check)
export const vetoControl = veto(claim)
// @ts-expect-error a claim is not its value
export const claimAsValue: WireScalar = claim
// @ts-expect-error a claim cannot be read as attested evidence
export const claimRead = view.read(claim)
// @ts-expect-error a claim has no value accessors
export const claimLength = wrap('alice').length
// @ts-expect-error a claim cannot stand in for the attested wire value it is compared against
export const claimAsObserved = corroborate(view, claim, claim, check)

// Only the seal mints wire checks, proofs and views.
// @ts-expect-error a structural comparator is not a registered wire check
export const forgedCheck: RegisteredWireCheck<string> = (a: string) => a
// @ts-expect-error an empty object is not an exhaustive-walk proof
export const forgedProof: ExhaustiveWalkProof = {}
// @ts-expect-error a structural object with view methods is not a sealed view
export const forgedView: EvidenceView = { read: () => 0 }

// Raw-wire decode: `ok: true` is unrepresentable for a pre-parsed lossy body.
export const decodedControl: DecodedValue<number> = { ok: true, source: 'raw_wire', value: 1 }
// @ts-expect-error a pre-parsed lossy body never decodes ok
export const lossyOk: DecodedValue<number> = { ok: true, source: 'pre_parsed_lossy', value: 1 }
