/**
 * C111-W1 freeze-preserving extraction (budget in `scripts/legacy-oracle-freeze.json`): pure, k2-safe helpers
 * of the retired tenancy canary kernel. Shrink-only: new behavior belongs on the causal replacement, never here.
 */
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph } from '../fact-graph/types.ts'

export function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v =>
    subtreeContainsCanary(v, canary, depth + 1),
  )
}
/** Scalar `x` spells `v` exactly (numbers by value: `42` / `"42"` / `"042"`). */
export const spells = (x: unknown, v: string): boolean => {
  if (typeof x !== 'string' && typeof x !== 'number') return false
  const s = String(x).trim()
  return s === v || (/^\d+$/.test(v) && /^-?\d+(?:\.0+)?$/.test(s) && Number(s) === Number(v))
}

export interface CanaryOwnershipInput {
  readonly graph: EvidenceFactGraph
  readonly anchor: OracleExchangeLike
  readonly mode: string
  readonly isBaseline: boolean
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly attackerPersona: string
  readonly peer: boolean
  readonly input: {
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
    readonly hostMintLedger: readonly {
      readonly canary: string
      readonly ownerTenant: string
      readonly ownerPersona: string
    }[]
  }
}
