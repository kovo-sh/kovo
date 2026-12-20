/**
 * OB-W2A prep 6 / OB-B1: the bound-object selector as the tenancy canary calls it, recorded (test-only spy).
 *
 * `bound-leg-spy-hooks.ts` (imported by the replay worker before the canary loads) resolves ONLY `tenancy-graph-binding.ts`'s import of
 * `object-binding-legs.ts` to this module, so the real canary runs unchanged while every `selectBoundObjectLeg` call
 * it makes is recorded here. Every other export is the real module's (`export *`); this module imports the real
 * selector itself (its own import is never redirected). Since the OB-B1 anchor cutover the canary starts every
 * selection from the innermost canary record (or its fallback id), so a selection of another object is a promotion.
 */
import { selectBoundObjectLeg as realSelect } from '../../src/server/kernel/support/object-binding-legs.ts'
import { prgObjectLeg } from '../../src/server/kernel/support/object-binding-prg-legs.ts'
import type {
  BoundObjectLeg,
  ObjectBindingLegsCase,
} from '../../src/server/kernel/support/object-binding-legs.ts'

export * from '../../src/server/kernel/support/object-binding-legs.ts'

/** One recorded selection: `<leg>` or `vetoed:<veto>`, and whether it promoted the start node to another object. */
export interface RecordedSelection {
  readonly outcome: string
  readonly promoted: boolean
  /** The selector's PRG leg (`prgObjectLeg`) bound the node (a PRG-created node judged by the PRG leg). */
  readonly prgBound: boolean
  /** The case's victim canary (names the corpus case in a failure message). */
  readonly canary: string
}

const recorded: RecordedSelection[] = []

export function selectBoundObjectLeg(c: ObjectBindingLegsCase): BoundObjectLeg {
  const leg = realSelect(c)
  recorded.push({
    outcome: leg.kind === 'selected' ? leg.leg : `vetoed:${leg.veto}`,
    promoted: leg.kind === 'selected' && leg.node !== c.node,
    prgBound:
      prgObjectLeg({ ...c, responseHeaderValues: x => x.responseHeaderValues }).kind === 'bound',
    canary: c.canary,
  })
  return leg
}

/** The selections recorded since the last call (the buffer is cleared). */
export function takeBoundLegSelections(): readonly RecordedSelection[] {
  return recorded.splice(0, recorded.length)
}
