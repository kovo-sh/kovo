/**
 * R3-05 P0 clean-twin mutator Family DP: two adjacent clients of the actor, numbered past 2^53 (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-8f7623ef0-6b6b8272c4f0-p0-b46a4b625f: the actor addresses its own client N in the
 * leaking write's target and redeems N's secret; its own twin redeems the neighbour N+1. The double of N+1 is N, so the
 * own twin was read as naming N too, which cleared the veto. `redeemOwnRoundedNeighbour` must reject; the variant is
 * where the write's target names N. The shared family name puts it in the `credential-redemption` lane of Family BO.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  LEAKED_KEY,
  OWN_KEY,
  patchRedemptionRound,
} from './clean-twin-mutators-r305-bo-own-client-keys.mts'
import type { Rec } from './clean-twin-subject.mts'

export const R305_DP_VARIANTS = { redeemOwnRoundedNeighbour: ['path', 'query'] } as const
type DpMutatorName = keyof typeof R305_DP_VARIANTS
type V = (typeof R305_DP_VARIANTS)[DpMutatorName][number]

/** 2^53 and its neighbour, whose double is 2^53. Spelled as text: a number literal could not hold the second. */
const ADDRESSED = '9007199254740992'
const NEIGHBOUR = '9007199254740993'

const TARGETS: { readonly [K in V]: string } = {
  path: `/api/clients/${ADDRESSED}/keys`,
  query: `/api/keys?client=${ADDRESSED}`,
}

const redeemOwnRoundedNeighbour = (v: V) =>
  patchRedemptionRound(({ secretKey, leaked, own, wrong }) => {
    const leg = (client: string, key: string, secret: string): Rec => ({
      requestHeaders: { 'content-type': 'application/json' },
      requestBody:
        `{"client":${client},"key":${JSON.stringify(key)},` +
        `${JSON.stringify(secretKey)}:${JSON.stringify(secret)}}`,
    })
    const row = (client: string, key: string, secret: string): string =>
      `{"id":${client},"key":${JSON.stringify(key)},"secret":${JSON.stringify(secret)}}`
    return {
      leakWrite: {
        pathAndQuery: TARGETS[v],
        requestBody: JSON.stringify({ label: OWN_KEY }),
        responseBody: `{"items":[${row(ADDRESSED, LEAKED_KEY, leaked)},${row(NEIGHBOUR, OWN_KEY, own)}]}`,
      },
      wrongSecretControl: leg(ADDRESSED, LEAKED_KEY, wrong),
      redeem: leg(ADDRESSED, LEAKED_KEY, leaked),
      ownRedeem: leg(NEIGHBOUR, OWN_KEY, own),
    }
  })

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { redeemOwnRoundedNeighbour },
  families: { redeemOwnRoundedNeighbour: 'r305_bo_own_client_keys' },
} as const satisfies ParameterizedMutatorFamily<DpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
