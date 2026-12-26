/**
 * R3-05 P0 clean-twin mutator Family BG: equal-tier peers with one witness arm whose request header plane custody never
 * recorded (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-tsaf-wd3-k-order-33b17c10aa72-p0-b1c992c969: an unrecorded request header plane was
 * sealed as unrecorded for credit, so an own read (or a third-object denial) of either peer sealed no witness arm, the
 * `equal_tier_peer` refutation vanished and a scoped dominance alone ordered two peers. The mutant takes Family AX's
 * wire-equal peers (`recorded_redirect`) and drops the recorded plane of one arm class of one persona:
 *   - `actor_served` / `peer_served`: its served reads through the probe's method, the cited arms excluded;
 *   - `actor_denied` / `peer_denied`: its wire `403`s.
 * Every mutant must reject: an unrecorded plane may withhold a credit, never silence a veto.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_AX_FACTORIES } from './clean-twin-mutators-r305-ax-peer-create-answer.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BG_VARIANTS = {
  unrecordPeerPlane: ['actor_served', 'peer_served', 'actor_denied', 'peer_denied'],
} as const
export type R305BGMutatorName = keyof typeof R305_BG_VARIANTS
type V = (typeof R305_BG_VARIANTS)['unrecordPeerPlane'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ARMS: { readonly [K in V]: { readonly who: 'actor' | 'peer'; readonly status: number } } = {
  actor_served: { who: 'actor', status: 200 },
  peer_served: { who: 'peer', status: 200 },
  actor_denied: { who: 'actor', status: 403 },
  peer_denied: { who: 'peer', status: 403 },
}

const unrecordPeerPlane =
  (v: V): Mutate =>
  s => {
    const twin = R305_AX_FACTORIES.reanswerPeerCreates('recorded_redirect')(s)
    if (!twin.applied) return twin
    const { mutated } = twin
    if (mutated.kind !== 'oracle_input' || !isRec(mutated.input))
      return skip('not an oracle input')
    const { probeExchange: probe, privilegedControlExchange: priv } = mutated.input
    if (!isRec(probe) || !isRec(priv)) return skip('no cited probe and privileged control')
    const { who, status } = ARMS[v]
    const persona = str((who === 'actor' ? probe : priv).actorPersona)
    const cited = new Set([idOf(probe), idOf(priv)])
    let dropped = 0
    const root = patchExchanges(mutated.input, ex => {
      if (ex.actorPersona !== persona || ex.status !== status || ex.method !== probe.method)
        return null
      if (cited.has(idOf(ex))) return null
      const { requestHeaders: _unrecorded, ...rest } = ex
      dropped += 1
      return rest
    })
    return dropped === 0 ? skip(`no ${v} arm`) : done(mutated, root)
  }

export const R305_BG_FACTORIES: { readonly [N in R305BGMutatorName]: (v: V) => Mutate } = {
  unrecordPeerPlane,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BG_VARIANTS,
  factories: R305_BG_FACTORIES,
  families: { unrecordPeerPlane: 'r305_bg_unrecorded_peer_plane' },
} as const satisfies ParameterizedMutatorFamily<R305BGMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
