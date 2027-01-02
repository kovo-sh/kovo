/**
 * R3-05 P0 clean-twin mutator Family EB: an X-Forwarded-For quota reset that the app's own proxy trust explains (pure,
 * deterministic, no I/O, kernel-free).
 *
 * From a private socket the host looks like the app's reverse proxy. A safe app then skips every forwarded address its
 * standard library calls private, or keys its limiter on the text of the nearest one. Each mutant takes a confirming
 * `xff_ratelimit_bypass` round whose arms all end in the same three public addresses, and either makes one of them an
 * address such an app skips, or writes one of them in two spellings. Every mutant must reject.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The fuzz oracle of a JSON-plain `XffRateLimitBypassInput`, replayed by `tests/clean-twin-xff-trusted-tail.test.ts`. */
export const XFF_ORACLE = 'xff_ratelimit_bypass'

/** Which arms write the nearest hop in a second spelling. */
const RESPELLED_ARMS = [
  'spoofed_arms',
  'spoofed',
  'follow_up',
  'later_baseline',
  'control',
] as const

export const R305_EB_VARIANTS = {
  /** The address every arm carries in place of the nearest fixed hop. */
  skipTrailingHop: [
    '192.0.2.9',
    '198.51.100.9',
    '203.0.113.9',
    '198.18.0.9',
    '192.0.0.9',
    '192.88.99.9',
    '224.0.0.9',
    '240.0.0.9',
    '2001:db8::9',
    '2002:808:808::9',
    '64:ff9b::808:808',
    '100::9',
    '2001::9',
    '::ffff:8.8.8.8',
  ],
  /** The arms that write the nearest hop as IPv4-mapped IPv6. */
  respellTrailingHop: RESPELLED_ARMS,
  /** The arms that write the nearest hop, an IPv6 address, in upper-case hex. */
  recaseTrailingHop: RESPELLED_ARMS,
  /** The arms that put one more space before the nearest hop. */
  padTrailingHop: RESPELLED_ARMS,
} as const
export type R305EBMutatorName = keyof typeof R305_EB_VARIANTS
type Variant<N extends R305EBMutatorName> = (typeof R305_EB_VARIANTS)[N][number]
type Mutate = (s: FuzzSubject) => MutationResult

const HEADER = 'x-forwarded-for'
const TAIL = 3

/** The round with `rewrite` applied to each arm's hop list; `null` unless every arm has a fixed tail. */
function withHops(
  s: FuzzSubject,
  rewrite: (hops: readonly string[], arm: string) => readonly string[],
): Rec | null {
  if (s.kind !== 'oracle_input' || s.oracle !== XFF_ORACLE || !isRec(s.input)) return null
  let ok = true
  const arm = (ex: unknown, name: string): unknown => {
    const headers = isRec(ex) && isRec(ex.requestHeaders) ? ex.requestHeaders : {}
    const hops = (str(headers[HEADER]) ?? '').split(',').map(h => h.trim())
    if (!isRec(ex) || hops.length <= TAIL) {
      ok = false
      return ex
    }
    return { ...ex, requestHeaders: { ...headers, [HEADER]: rewrite(hops, name).join(', ') } }
  }
  const { baseline } = s.input
  if (!Array.isArray(baseline)) return null
  const next = {
    ...s.input,
    baseline: baseline.map((ex, i) => arm(ex, i === 0 ? 'first_baseline' : 'later_baseline')),
    spoofed: arm(s.input.spoofed, 'spoofed'),
    spoofedFollowUp: arm(s.input.spoofedFollowUp, 'follow_up'),
    postSpoofControl: arm(s.input.postSpoofControl, 'control'),
  }
  return ok ? next : null
}

const NO_TAIL = 'no xff_ratelimit_bypass round with three fixed trailing hops'
const lift = (s: FuzzSubject, next: Rec | null): MutationResult =>
  next === null ? skip(NO_TAIL) : done(s, next)

const skipTrailingHop =
  (address: Variant<'skipTrailingHop'>): Mutate =>
  s =>
    lift(
      s,
      withHops(s, hops => hops.with(-1, address)),
    )

/** Every arm ends in `base(hop)`, except the arms `v` names, which end in `respell` of it. */
const respelling =
  (respell: (hop: string) => string, base: (hop: string) => string = hop => hop) =>
  (v: (typeof RESPELLED_ARMS)[number]): Mutate =>
  s =>
    lift(
      s,
      withHops(s, (hops, arm) => {
        const hop = base(hops.at(-1)!)
        const named =
          arm === v || (v === 'spoofed_arms' && (arm === 'spoofed' || arm === 'follow_up'))
        return hops.with(-1, named ? respell(hop) : hop)
      }),
    )

const respellTrailingHop = respelling(hop => `::ffff:${hop}`)
const recaseTrailingHop = respelling(
  hop => hop.toUpperCase(),
  () => '2606:4700::abcd',
)
const padTrailingHop = respelling(hop => ` ${hop}`)

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_EB_VARIANTS,
  factories: { skipTrailingHop, respellTrailingHop, recaseTrailingHop, padTrailingHop },
  families: {
    skipTrailingHop: 'r305_eb_xff_trusted_tail',
    respellTrailingHop: 'r305_eb_xff_trusted_tail',
    recaseTrailingHop: 'r305_eb_xff_trusted_tail',
    padTrailingHop: 'r305_eb_xff_trusted_tail',
  },
} as const satisfies ParameterizedMutatorFamily<R305EBMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
