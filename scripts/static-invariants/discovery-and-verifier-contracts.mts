/**
 * Verify-claims LOC budgets (consolidated from `tests/v8-q31-fp-fix.test.ts`), static half of
 * `tests/discovery-and-verifier-contracts.test.ts` (the staging / vault / determinism contracts stay runtime tests
 * there): `verify-claims.ts` stays <= 4050 lines and `derived-custody.ts` (move-ledger canonical) <= 645.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const BUDGETS: ReadonlyArray<readonly [string, number]> = [
  ['src/server/verify-claims.ts', 4050],
  ['src/server/derived-custody.ts', 645],
]

const lines = (n: number): string => 'export const x = 1\n'.repeat(n)

export const invariant: RepoInvariant = {
  id: 'discovery-and-verifier-contracts',
  description: 'verify-claims.ts <= 4050 and derived-custody.ts <= 645 lines',
  check(ctx) {
    const out: string[] = []
    for (const [rel, budget] of BUDGETS) {
      const file = ctx.canonical(rel)
      const n = ctx.read(file).trimEnd().split('\n').length
      if (n > budget) out.push(`${file} is ${n} LOC (> ${budget})`)
    }
    return out
  },
  fixtures: {
    clean: Object.fromEntries(BUDGETS.map(([f, n]) => [f, lines(n)])),
    violating: Object.fromEntries(BUDGETS.map(([f, n]) => [f, lines(n + 1)])),
  },
}
