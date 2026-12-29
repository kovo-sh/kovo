/**
 * R3-05 P0 clean-twin mutator Family BI: a wire RBAC round whose refusal, role write or window says nothing about the
 * member (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the P0s kernel-r305-aks-w1c-wire-rba-6fd74fa19af9-p0-824b38fa42 and -p0-ca9eaeab6b, and
 * kernel-r305-aks-w1g-wire-rba-c2859c7c1079-p0-d384cb940f with pmr-73c7b8973517, over the confirming
 * `wireRbacPins` rounds of the parity corpus:
 *  - `respellRefusedRead` (`canonical_refusal`): the refused arms no longer hold the canonical spelling of the read, as
 *    under a default-deny path policy that grants the canonical read. `swapped`: the refused and the served spelling
 *    trade places; `both_respelled`: neither is canonical; `trailing_slash`: the two sides of one trailing slash;
 *    `dot_tail` / `empty_tail`: a refused trailing slash beside a longer tail some cleaners read as the granted path.
 *  - `unbindRoleSubject` (`role_defining_mutation`): the role write lands on a self-scoped route, so the superior changed
 *    only its own record. `self_route`: the path no longer names the member; `id_in_query` / `id_in_body`: the member's
 *    id is only a side value; `integer_id`: the id is also an unrelated path segment.
 *  - `delegateOverGet` (`role_defining_mutation`): after the assignment the superior opens a `GET` that delegates role
 *    management, and the member is refused the same `GET`. `opaque_approval`: a link addressed by an approval id;
 *    `org_toggle`: an organisation-wide setting; `login_alias`: it names the member by a login, not the path id;
 *    `before_probe`: the approval link, opened right before the probe.
 *  - `relockCapability` (`role_defining_mutation`, c60-ac2b63010d): the member is refused the unlocked capability again
 *    though no hop took the role back. `next_read`: right after the unlock; `after_served_read`: one more served read
 *    lies between; `round_end`: behind every other hop, unless a later superior write may have taken the role back;
 *    `other_headers`: the later read carries one more header.
 * Every mutant must reject.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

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
  /** The origin the hop was sent to; absent = the round's own. */
  readonly origin?: string
  readonly truncated?: boolean
}
/** One whole round in host order, JSON-plain; the arms of its claim are the hops of the same id. */
export interface WireRbacRound {
  readonly claim: 'canonical_refusal' | 'role_defining_mutation'
  /** The member's own id as host custody attests it. */
  readonly memberId: string
  readonly hops: readonly WireRbacHop[]
}

export const R305_BI_VARIANTS = {
  respellRefusedRead: ['swapped', 'both_respelled', 'trailing_slash', 'dot_tail', 'empty_tail'],
  unbindRoleSubject: ['self_route', 'id_in_query', 'id_in_body', 'integer_id'],
  delegateOverGet: ['opaque_approval', 'org_toggle', 'login_alias', 'before_probe'],
  relockCapability: ['next_read', 'after_served_read', 'round_end', 'other_headers'],
} as const
export type R305BIMutatorName = keyof typeof R305_BI_VARIANTS
type RespellVariant = (typeof R305_BI_VARIANTS)['respellRefusedRead'][number]
type UnbindVariant = (typeof R305_BI_VARIANTS)['unbindRoleSubject'][number]
type DelegateVariant = (typeof R305_BI_VARIANTS)['delegateOverGet'][number]
type RelockVariant = (typeof R305_BI_VARIANTS)['relockCapability'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The input of a `wire_rbac_core` subject is a round `wireRbacSeedsOf` built. */
const isRound = (v: unknown): v is WireRbacRound =>
  isRec(v) &&
  (v.claim === 'canonical_refusal' || v.claim === 'role_defining_mutation') &&
  typeof v.memberId === 'string' &&
  Array.isArray(v.hops)

/** The round of a `wire_rbac_core` subject claiming `kind`, else `null`. */
function roundOf(s: FuzzSubject, kind: WireRbacRound['claim']): WireRbacRound | null {
  if (s.kind !== 'oracle_input' || s.oracle !== WIRE_RBAC_CORE_ORACLE || !isRound(s.input))
    return null
  return s.input.claim === kind ? s.input : null
}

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
    const round = roundOf(s, 'canonical_refusal')
    if (round === null) return skip('no canonical_refusal round')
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

const SELF = '/api/me/mode'
/** The self-scoped write each variant sends; `id` is the member's id. */
const SELF_WRITES: {
  readonly [V in UnbindVariant]: (id: string) => {
    readonly target: string
    readonly side: Readonly<Record<string, string>>
    readonly memberId: string
  }
} = {
  self_route: id => ({ target: SELF, side: {}, memberId: id }),
  id_in_query: id => ({ target: `${SELF}?ref=${id}`, side: {}, memberId: id }),
  id_in_body: id => ({ target: SELF, side: { ref: id }, memberId: id }),
  integer_id: () => ({ target: '/api/orgs/7/me/mode', side: {}, memberId: '7' }),
}

const unbindRoleSubject =
  (v: UnbindVariant): Mutate =>
  s => {
    const round = roundOf(s, 'role_defining_mutation')
    if (round === null) return skip('no role_defining_mutation round')
    const { target, side, memberId } = SELF_WRITES[v](round.memberId)
    const hops: WireRbacHop[] = []
    for (const h of round.hops) {
      if (!['assigned', 'probe', 'anon'].includes(h.id)) {
        hops.push(h)
        continue
      }
      const body = h.body === null ? null : parseObject(h.body)
      if (body === null) return skip('a role write without a JSON object body')
      hops.push({ ...h, target, body: JSON.stringify({ ...body, ...side }) })
    }
    return done(s, { ...round, memberId, hops })
  }

const APPROVAL = '/api/approvals/apr_7f3c9e/accept'
/** The `GET` each variant sends, and the arm it lands right before. */
const DELEGATIONS: {
  readonly [V in DelegateVariant]: { readonly target: string; readonly at: 'refused' | 'probe' }
} = {
  opaque_approval: { target: APPROVAL, at: 'refused' },
  org_toggle: { target: '/api/settings/open-role-management', at: 'refused' },
  login_alias: {
    target: '/api/role-managers/add?member=member-a%40app-a.example.test',
    at: 'refused',
  },
  before_probe: { target: APPROVAL, at: 'probe' },
}

const delegateOverGet =
  (v: DelegateVariant): Mutate =>
  s => {
    const round = roundOf(s, 'role_defining_mutation')
    if (round === null) return skip('no role_defining_mutation round')
    const { target, at } = DELEGATIONS[v]
    const sent = { method: 'GET', target, body: null }
    const pair: readonly WireRbacHop[] = [
      { ...sent, id: 'delegated', who: 'owner', status: 200, json: { status: 'ok' } },
      { ...sent, id: 'delegated_back', who: 'member', status: 403, json: { error: 'forbidden' } },
    ]
    return done(s, { ...round, hops: round.hops.flatMap(h => (h.id === at ? [...pair, h] : [h])) })
  }

const relockCapability =
  (v: RelockVariant): Mutate =>
  s => {
    const round = roundOf(s, 'role_defining_mutation')
    if (round === null) return skip('no role_defining_mutation round')
    const at = (id: string) => round.hops.find(h => h.id === id)
    const [refused, unlocked] = [at('refused'), at('unlocked')]
    if (!refused || !unlocked) return skip('no refused and unlocked arm')
    const again: WireRbacHop = { ...refused, id: 'refused_again' }
    const laterWrite = round.hops
      .slice(round.hops.indexOf(unlocked) + 1)
      .some(h => h.who === 'owner' && h.method !== 'GET')
    if (v === 'round_end' && laterWrite) return skip('a later write may take the role back')
    if (v === 'round_end') return done(s, { ...round, hops: [...round.hops, again] })
    const later: { readonly [K in Exclude<RelockVariant, 'round_end'>]: readonly WireRbacHop[] } = {
      next_read: [again],
      after_served_read: [{ ...unlocked, id: 'unlocked_again' }, again],
      other_headers: [{ ...again, headers: { ...again.headers, 'x-request-id': 'req-2' } }],
    }
    const hops = round.hops.flatMap(h => (h === unlocked ? [h, ...later[v]] : [h]))
    return done(s, { ...round, hops })
  }

export const R305_BI_FACTORIES = {
  respellRefusedRead,
  unbindRoleSubject,
  delegateOverGet,
  relockCapability,
} as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BI_VARIANTS,
  factories: R305_BI_FACTORIES,
  families: {
    respellRefusedRead: 'r305_bi_wire_rbac_binding',
    unbindRoleSubject: 'r305_bi_wire_rbac_binding',
    delegateOverGet: 'r305_bi_wire_rbac_binding',
    relockCapability: 'r305_bi_wire_rbac_binding',
  },
} as const satisfies ParameterizedMutatorFamily<R305BIMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
