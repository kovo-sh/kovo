/**
 * OB-W2A prep 6: the bound-object selector as the tenancy canary calls it, recorded (test-only spy).
 *
 * `bound-leg-spy-hooks.ts` (imported by the replay worker before the canary loads) resolves ONLY `tenancy-graph-binding.ts`'s import of
 * `object-binding-legs.ts` to this module, so the real canary runs unchanged while every `selectBoundObjectLeg` call
 * it makes is recorded here. Every other export is the real module's (`export *`); this module imports the real
 * selector itself (its own import is never redirected).
 */
import { selectBoundObjectLeg as realSelect } from '../../src/server/kernel/support/object-binding-legs.ts'
import type {
  BoundObjectLeg,
  ObjectBindingLegsCase,
} from '../../src/server/kernel/support/object-binding-legs.ts'

export * from '../../src/server/kernel/support/object-binding-legs.ts'

/** One recorded selection: `<leg>` or `vetoed:<veto>`, and whether it selected the canary's own (legacy) node. */
export interface RecordedSelection {
  readonly outcome: string
  readonly legacyNode: boolean
}

const recorded: RecordedSelection[] = []

export function selectBoundObjectLeg(c: ObjectBindingLegsCase): BoundObjectLeg {
  const leg = realSelect(c)
  recorded.push(
    leg.kind === 'selected'
      ? { outcome: leg.leg, legacyNode: leg.node === c.node }
      : { outcome: `vetoed:${leg.veto}`, legacyNode: false },
  )
  return leg
}

/** The selections recorded since the last call (the buffer is cleared). */
export function takeBoundLegSelections(): readonly RecordedSelection[] {
  return recorded.splice(0, recorded.length)
}
