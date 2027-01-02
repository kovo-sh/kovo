/**
 * R3-05 P0 clean-twin mutator Family CZ: a holding state the kernel does not list, past the JSON walk ceiling (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-w2-gap2-recal-39541a615f50-p0-a83ed5101a: the clipped lifecycle veto held only on a
 * listed intermediate word, so an answer whose state past the ceiling is spelled any other way read as one with no state
 * and the round confirmed, though every later read shows the record pending. The mutant is `hidePendingState` of family
 * `r305_cx_clipped_veto_marker` with the answer's own state respelled. The `after_ordinary` variants also show an ordinary
 * state on a related record before the filler. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-clipped-unlisted-state-005bdb9bd194.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { MUTATOR_FAMILY_MODULE as CLIPPED_VETO_MARKER } from './clean-twin-mutators-r305-cx-clipped-veto-marker-7af6e1d72ee4.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CZ_VARIANTS = {
  hideUnlistedState: ['nodes', 'depth', 'nodes_after_ordinary', 'depth_after_ordinary'],
} as const
type V = (typeof R305_CZ_VARIANTS)['hideUnlistedState'][number]

const SHAPE: {
  readonly [K in V]: {
    readonly ceiling: 'nodes' | 'depth'
    readonly state: string
    readonly head: Rec
  }
} = {
  nodes: { ceiling: 'nodes', state: 'on_hold', head: {} },
  depth: { ceiling: 'depth', state: 'needs_countersign', head: {} },
  nodes_after_ordinary: {
    ceiling: 'nodes',
    state: 'needs_countersign',
    head: { related: [{ status: 'open' }] },
  },
  depth_after_ordinary: {
    ceiling: 'depth',
    state: 'on_hold',
    head: { related: [{ status: 'open' }] },
  },
}

const hideUnlistedState =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    const { ceiling, state, head } = SHAPE[v]
    const pending = CLIPPED_VETO_MARKER.factories.hidePendingState(ceiling)(s)
    if (!pending.applied) return pending
    const input = pending.mutated.kind === 'oracle_input' ? pending.mutated.input : null
    if (!isRec(input) || !Array.isArray(input.exchanges)) return skip('no corpus case')
    const exchanges = input.exchanges.filter(isRec)
    const probe = exchanges.find(x => x.arm === 'probe')
    const answer: unknown = JSON.parse(str(probe?.body) ?? 'null')
    if (!isRec(answer)) return skip('the probe answers no record')
    const body = JSON.stringify({ ...head, ...answer, status: state })
    return done(s, { ...input, exchanges: exchanges.map(x => (x === probe ? { ...x, body } : x)) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CZ_VARIANTS,
  factories: { hideUnlistedState },
  families: { hideUnlistedState: 'r305_cz_clipped_unlisted_state' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CZ_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
