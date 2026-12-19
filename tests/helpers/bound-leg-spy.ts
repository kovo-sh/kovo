/**
 * OB-W2A prep 6 / 7: the bound-object selector as the tenancy canary calls it, recorded (test-only spy).
 *
 * `bound-leg-spy-hooks.ts` (imported by the replay worker before the canary loads) resolves ONLY `tenancy-graph-binding.ts`'s import of
 * `object-binding-legs.ts` to this module, so the real canary runs unchanged while every `selectBoundObjectLeg` call
 * it makes is recorded here. Every other export is the real module's (`export *`); this module imports the real
 * selector itself (its own import is never redirected).
 *
 * OB-W2A prep 7: each call is also replayed STANDALONE: the same case started from the innermost canary record the
 * legacy anchor binding saw (`noteLegacyAnchor`, reported by `victim-node-spy.ts`), never from the id it picked, and
 * classified against the legacy node: `same` (it selects the legacy-bound object), `vetoed`, or `other`.
 */
import { selectBoundObjectLeg as realSelect } from '../../src/server/kernel/support/object-binding-legs.ts'
import type {
  BoundObjectLeg,
  ObjectBindingLegsCase,
} from '../../src/server/kernel/support/object-binding-legs.ts'
import {
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../../src/server/kernel/support/entity-handle.ts'

export * from '../../src/server/kernel/support/object-binding-legs.ts'

/** A standalone selection against the legacy node: same object, vetoed, a different object, or no legacy start. */
export type StandaloneClass = 'same' | 'vetoed' | 'other' | 'unstarted'

/** One recorded selection: `<leg>` or `vetoed:<veto>`, and whether it selected the canary's own (legacy) node. */
export interface RecordedSelection {
  readonly outcome: string
  readonly legacyNode: boolean
  /** The standalone replay from the innermost canary record (`<leg>` / `vetoed:<veto>`), and its class. */
  readonly standalone: { readonly outcome: string; readonly cls: StandaloneClass }
  /** The case's victim canary (names the corpus case in a failure message). */
  readonly canary: string
}

interface LegacyAnchor {
  readonly id: string | null
  readonly inner: string | null
}

const recorded: RecordedSelection[] = []
let legacy: LegacyAnchor | null = null

/** The legacy anchor binding of the evaluation now in flight (its bound id and innermost canary record). */
export function noteLegacyAnchor(a: LegacyAnchor): void {
  legacy = a
}

const outcomeOf = (leg: BoundObjectLeg): string =>
  leg.kind === 'selected' ? leg.leg : `vetoed:${leg.veto}`

function standaloneOf(c: ObjectBindingLegsCase): RecordedSelection['standalone'] {
  const start = legacy?.inner ?? null
  const key = start === null ? null : objectBindingKey(victimPrivateObjectHandle(start))
  if (key === null) return { outcome: 'unstarted', cls: 'unstarted' }
  const leg = realSelect({ ...c, node: key })
  const cls: StandaloneClass =
    leg.kind === 'vetoed' ? 'vetoed' : leg.node === c.node ? 'same' : 'other'
  return { outcome: outcomeOf(leg), cls }
}

export function selectBoundObjectLeg(c: ObjectBindingLegsCase): BoundObjectLeg {
  const leg = realSelect(c)
  recorded.push({
    outcome: outcomeOf(leg),
    legacyNode: leg.kind === 'selected' && leg.node === c.node,
    standalone: standaloneOf(c),
    canary: c.canary,
  })
  legacy = null
  return leg
}

/** The selections recorded since the last call (the buffer is cleared). */
export function takeBoundLegSelections(): readonly RecordedSelection[] {
  return recorded.splice(0, recorded.length)
}
