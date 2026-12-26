/** Pure kernel boolean pair primitives: oracle-seam-only minting (no unregistered fallback), parity + carrier guards. */
import { verifyBooleanArmBaseParityCore } from './boolean-parity-core.ts'
import type { SqlBooleanBreakout } from '../../proof-kernel/boolean-differential.ts'
import type { HostMintedBooleanPairChallenge } from './boolean-parity-core.ts'
import { booleanBaseClauseRejection, booleanPairBaseValueRejection } from './boolean-base-scalar.ts'

export { booleanPairBaseValueRejection }
export type { SqlBooleanBreakout }

export type BooleanPairStyle = 'numeric' | 'single_quote' | 'double_quote'

/** Decoded arg enclosing a boolean base must be a scalar literal, not a DSL clause (`numeric`: the literal itself). */
export function booleanCarrierRejection(
  carrier: string,
  style?: BooleanPairStyle,
): 'intentional_query_dsl_slot' | null {
  const c = carrier.trim()
  const clause =
    style === 'numeric' ? booleanPairBaseValueRejection(c, style) : booleanBaseClauseRejection(c)
  return clause ? 'intentional_query_dsl_slot' : null
}

export interface HostMintedBooleanPair {
  readonly challengeId: string
  readonly baseValue: string
  readonly style: BooleanPairStyle
  readonly sqlBreakout?: SqlBooleanBreakout
  readonly param?: string | null
  readonly trueSuffix: string
  readonly falseSuffix: string
  readonly trueValue: string
  readonly falseValue: string
  readonly mintedAtMs: number
}

export interface BooleanPairMintOracle {
  mintBooleanPair(
    baseValue: string,
    opts?: { style?: BooleanPairStyle; param?: string | null; sqlBreakout?: SqlBooleanBreakout },
  ): HostMintedBooleanPairChallenge
}

/** Mint a registered host pair via the kernel oracle seam; fails closed on a non-scalar base or missing oracle. */
export function mintHostBooleanPair(
  baseValue: string,
  options: {
    style?: BooleanPairStyle
    param?: string | null
    sqlBreakout?: SqlBooleanBreakout
    oracle: BooleanPairMintOracle
  },
): HostMintedBooleanPair {
  if (typeof baseValue !== 'string' || baseValue.trim().length === 0) {
    throw new Error(
      'mintHostBooleanPair requires a non-empty baseValue (empty-base standalone predicates are forbidden).',
    )
  }
  if (!options?.oracle || typeof options.oracle.mintBooleanPair !== 'function') {
    throw new Error(
      'mintHostBooleanPair requires the kernel host-minted oracle (unregistered standalone boolean pairs are forbidden).',
    )
  }
  const style: BooleanPairStyle = options.style ?? 'numeric'
  const rejected = booleanPairBaseValueRejection(baseValue, style)
  if (rejected) {
    throw new Error(
      `mintHostBooleanPair rejected baseValue (${rejected}): pass a plain scalar data literal matching style "${style}", ` +
        'never a query-DSL filter clause.',
    )
  }
  return options.oracle.mintBooleanPair(baseValue, {
    style,
    ...(options.sqlBreakout !== undefined ? { sqlBreakout: options.sqlBreakout } : {}),
    ...(options.param !== undefined ? { param: options.param } : {}),
  })
}

/** Handler-side defense-in-depth wrapper over `verifyBooleanArmBaseParityCore`. */
export function verifyBooleanArmBaseParity(input: {
  controlValue: string
  variantValue: string
  baselineValue?: string
  hostPair?: HostMintedBooleanPair
}):
  | {
      ok: true
      sharedBase: string | null
      controlTruth: boolean | null
      variantTruth: boolean | null
    }
  | { ok: false; reason: string } {
  return verifyBooleanArmBaseParityCore(input)
}
