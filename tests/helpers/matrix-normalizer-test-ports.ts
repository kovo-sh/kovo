/**
 * The ONE test factory for the `kovo.matrix` normalizer's mint-custody port (`MatrixMintCustody`): a ledger of live
 * canary mints a spec may carry, recording every handle the normalizer retires. Matrix deps literals spread it instead
 * of hand-writing partial port objects.
 */
import type {
  MatrixCanaryMint,
  MatrixMintCustody,
} from '../../src/server/verify/coding-prove/prove-matrix-spec.ts'

export interface MatrixMintCustodyFake extends MatrixMintCustody {
  /** Every handle the normalizer retired, in order. */
  readonly retired: string[]
}

/** A mint-custody fake over `mints` (default: no live canary mint, so nothing is ever normalized). */
export function matrixMintCustodyFake(
  mints: readonly MatrixCanaryMint[] = [],
): MatrixMintCustodyFake {
  const live = [...mints]
  const retired: string[] = []
  return {
    canaryMints: () => live,
    retire: handle => {
      retired.push(handle)
      const at = live.findIndex(m => m.handle === handle)
      if (at !== -1) live.splice(at, 1)
    },
    retired,
  }
}
