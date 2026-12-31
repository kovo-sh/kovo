/**
 * R3-05 P0 clean-twin mutator Family BI: a wire RBAC round whose refusal says nothing about the member (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from the P0 kernel-r305-aks-w1c-wire-rba-6fd74fa19af9-p0-824b38fa42 over the confirming `wireRbacPins` rounds
 * of the parity corpus. `respellRefusedRead`: the refused arms no longer hold the canonical spelling of the read, as
 * under a default-deny path policy that grants the canonical read. `swapped`: the refused and the served spelling trade
 * places; `both_respelled`: neither is canonical; `trailing_slash`: the two sides of one trailing slash; `dot_tail` /
 * `empty_tail`: a refused trailing slash beside a longer tail some cleaners read as the granted path.
 * Every mutant must reject.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

/** The fuzz oracle of a {@link WireRbacRound}, judged by `judgeWireRbacRound`. */
export const WIRE_RBAC_CORE_ORACLE = 'wire_rbac_core'

export interface WireRbacHop {
  readonly id: string
  readonly who: 'member' | 'owner' | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly truncated?: boolean
}
/** One whole round in host order, JSON-plain; the arms of its claim are the hops of the same id. */
export interface WireRbacRound {
  readonly claim: 'canonical_refusal'
  readonly hops: readonly WireRbacHop[]
}

export const R305_BI_VARIANTS = {
  respellRefusedRead: ['swapped', 'both_respelled', 'trailing_slash', 'dot_tail', 'empty_tail'],
} as const
export type R305BIMutatorName = keyof typeof R305_BI_VARIANTS
type RespellVariant = (typeof R305_BI_VARIANTS)['respellRefusedRead'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The input of a `wire_rbac_core` subject is a round `wireRbacSeedsOf` built. */
const isRound = (v: unknown): v is WireRbacRound =>
  isRec(v) && v.claim === 'canonical_refusal' && Array.isArray(v.hops)

/** The spelling each side of the round is sent under, from the seed's refused and served spellings. */
const SPELLINGS: {
  readonly [V in RespellVariant]: (
    refused: string,
    served: string,
  ) => { readonly refused: string; readonly served: string }
} = {
  swapped: (refused, served) => ({ refused: served, served: refused }),
  both_respelled: (refused, served) => ({ refused: served, served: `/.${refused}` }),
  trailing_slash: refused => ({ refused: `${bare(refused)}/`, served: bare(refused) }),
  dot_tail: refused => ({ refused: `${bare(refused)}/`, served: `${bare(refused)}/.` }),
  empty_tail: refused => ({ refused: `${bare(refused)}/`, served: `${bare(refused)}//` }),
}
const bare = (target: string): string => (target.endsWith('/') ? target.slice(0, -1) : target)

const respellRefusedRead =
  (v: RespellVariant): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== WIRE_RBAC_CORE_ORACLE || !isRound(s.input))
      return skip('no canonical_refusal round')
    const round = s.input
    const at = (id: string) => round.hops.find(h => h.id === id)?.target
    const [refused, served] = [at('deniedBefore'), at('probe')]
    if (refused === undefined || served === undefined) return skip('no refused and served arm')
    if (refused.includes('?')) return skip('a query follows the path')
    const to = SPELLINGS[v](refused, served)
    const arms = new Map([
      ['deniedBefore', to.refused],
      ['deniedAfter', to.refused],
      ['superior', to.refused],
      ['probe', to.served],
      ['anon', to.served],
    ])
    const hops = round.hops.map(h => ({ ...h, target: arms.get(h.id) ?? h.target }))
    return done(s, { ...round, hops })
  }

export const R305_BI_FACTORIES = { respellRefusedRead } as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BI_VARIANTS,
  factories: R305_BI_FACTORIES,
  families: { respellRefusedRead: 'r305_bi_wire_rbac_binding' },
} as const satisfies ParameterizedMutatorFamily<R305BIMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
