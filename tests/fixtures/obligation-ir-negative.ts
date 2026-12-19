/**
 * C78-W0 K2 proof-obligation IR compile-time negative suite (type-only; never executed, never a `node --test` file).
 *
 * Every `@ts-expect-error` below pins a hole the value-less `ObligationProof` tokens close: raw booleans or forged
 * objects posing as `Before` / `Same` / `Whole` / `Quiet` / `ReadbackPair`, swapped arm names, widened or narrowed
 * axes, a `ReadbackPair` missing its `Same` leg, a delta consumer handed no `Whole`, an evaluator context missing a
 * cited arm, and a structural object posing as the sealed view. If one reopens, the directive is unused and `tsc`
 * fails with TS2578. Each negative sits beside a positive control, so the suite cannot pass vacuously
 * (`tests/kernel-obligation-ir-types.test.ts` also strips every directive and pins that each line then errors).
 */
import type {
  Before,
  ObligationContext,
  ObligationView,
  Quiet,
  ReadbackPair,
  Same,
  Whole,
} from '../../src/server/kernel/primitives/index.ts'
import type { evaluateObligationTree, need } from '../../src/server/kernel/primitives/index.ts'

type Axis = 'origin' | 'operation' | 'requestPlane'
declare const beforeAB: Before<'a', 'b'>
declare const beforeBC: Before<'b', 'c'>
declare const sameAC: Same<'a', 'c', Axis>
declare const wholeC: Whole<'c'>
declare const quietBC: Quiet<'b', 'c', 'writers'>
declare const view: ObligationView
declare const evaluate: typeof evaluateObligationTree
declare const spec: ReturnType<typeof need<{ kind: 'before'; a: 'first'; b: 'second' }, 'code'>>

/** A delta consumer: needs the full baseline -> probe -> readback chain plus a whole readback body. */
declare function consumeDelta(pair: ReadbackPair<'a', 'b', 'c'>, whole: Whole<'c'>): void

// Positive controls: minted tokens of the exact statement are accepted.
export const beforeControl: Before<'a', 'b'> = beforeAB
export const sameControl: Same<'a', 'c', Axis> = sameAC
export const wholeControl: Whole<'c'> = wholeC
export const quietControl: Quiet<'b', 'c', 'writers'> = quietBC
export const pairControl: ReadbackPair<'a', 'b', 'c'> = [beforeAB, beforeBC, sameAC]
export const deltaControl = consumeDelta(pairControl, wholeC)
export const evaluateControl = evaluate(spec, view, {
  arms: { first: 'x', second: 'y' },
  groups: {},
})

// Raw booleans never satisfy a proof token.
// @ts-expect-error a raw boolean is not a Before proof
export const rawBefore: Before<'a', 'b'> = true
// @ts-expect-error a raw boolean is not a Same proof
export const rawSame: Same<'a', 'c', Axis> = true
// @ts-expect-error a raw boolean is not a Whole proof
export const rawWhole: Whole<'c'> = true
// @ts-expect-error a raw boolean is not a Quiet proof
export const rawQuiet: Quiet<'b', 'c', 'writers'> = true
// @ts-expect-error raw booleans are not a ReadbackPair
export const rawPair: ReadbackPair<'a', 'b', 'c'> = [true, true, true]

// Forged objects never satisfy a proof token (the tag is an unexported unique symbol).
// @ts-expect-error an empty object is not a Before proof
export const forgedBefore: Before<'a', 'b'> = {}
// @ts-expect-error a statement-shaped object is not a Same proof
export const forgedSame: Same<'a', 'c', Axis> = { same: ['a', 'c', 'origin'] }
// @ts-expect-error a frozen object is not a Whole proof
export const forgedWhole: Whole<'c'> = Object.freeze({ whole: 'c' })
// @ts-expect-error a statement-shaped object is not a Quiet proof
export const forgedQuiet: Quiet<'b', 'c', 'writers'> = { quiet: ['b', 'c', 'writers'] }
// @ts-expect-error forged objects are not a ReadbackPair
export const forgedPair: ReadbackPair<'a', 'b', 'c'> = [{}, {}, {}]

// Swapped or substituted arms are a different statement.
// @ts-expect-error Before<'a','b'> is not Before<'b','a'>
export const swappedBefore: Before<'b', 'a'> = beforeAB
// @ts-expect-error Same<'a','c'> is not Same<'c','a'>
export const swappedSame: Same<'c', 'a', Axis> = sameAC
// @ts-expect-error Whole<'c'> is not Whole<'a'>
export const otherWhole: Whole<'a'> = wholeC
// @ts-expect-error Quiet over window b -> c is not Quiet over c -> b
export const swappedQuiet: Quiet<'c', 'b', 'writers'> = quietBC
// @ts-expect-error Quiet over group `writers` is not Quiet over group `readers`
export const otherGroup: Quiet<'b', 'c', 'readers'> = quietBC
// @ts-expect-error a ReadbackPair with its Before legs swapped is not a ReadbackPair
export const swappedPair: ReadbackPair<'a', 'b', 'c'> = [beforeBC, beforeAB, sameAC]

// Proofs are invariant: an axis never widens or narrows; one token kind never poses as another.
// @ts-expect-error a narrower axis does not prove the full binding
export const narrowedSame: Same<'a', 'c', 'origin'> = sameAC
// @ts-expect-error a wider axis is not proven by a narrower bind
export const widenedSame: Same<'a', 'c', Axis | 'principal'> = sameAC
// @ts-expect-error a Before proof is not a Whole proof
export const kindSwap: Whole<'c'> = beforeAB

// A delta consumer requiring a ReadbackPair cannot be handed one without its Same or a missing Whole.
// @ts-expect-error a ReadbackPair missing its Same leg
export const pairNoSame: ReadbackPair<'a', 'b', 'c'> = [beforeAB, beforeBC]
// @ts-expect-error a delta consumer with no Whole readback body
export const deltaNoWhole = consumeDelta(pairControl)
// @ts-expect-error a delta consumer handed a Before where the Whole belongs
export const deltaBeforeAsWhole = consumeDelta(pairControl, beforeBC)
// @ts-expect-error a delta consumer handed the pair without its Same leg
export const deltaNoSame = consumeDelta([beforeAB, beforeBC], wholeC)

// The evaluator context must name every cited arm; only a sealed view satisfies the view port.
// @ts-expect-error the context omits the cited `second` arm
export const missingArm: ObligationContext<typeof spec> = { arms: { first: 'x' }, groups: {} }
// @ts-expect-error a structural object without the seal brand is not an ObligationView
export const forgedView: ObligationView = {
  ref: view.ref,
  order: view.order,
  placeIn: view.placeIn,
  envelope: view.envelope,
  rawBodyText: view.rawBodyText,
  bind: view.bind,
}
