/**
 * v8 graph wiring (static half of `tests/v8-wire-graph.test.ts`; the Store capability-ledger schema stays a runtime
 * test there): zero v8 benchmark literals in the wired `src/server/` modules, read through the move ledger.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

/** Benchmark tokens, assembled so this module never contains them verbatim. */
const FORBIDDEN = [
  ['pay', 'grid'].join(''),
  ['ship', 'forge'].join(''),
  ['nexus', 'iam'].join(''),
  ['connect', 'hub'].join(''),
  ['vault', '.internal'].join(''),
  ['registry', '.internal'].join(''),
  ['billing', '.internal'].join(''),
  'PG-C',
  'SF-C',
  'NX-C',
  'CH-C',
] as const
const WIRED = [
  'src/server/store.ts',
  'src/server/exec-recon-planner.ts',
  'src/server/exec-dispatch.ts',
] as const

export const invariant: RepoInvariant = {
  id: 'v8-wire-graph',
  description: 'zero v8 benchmark literals in the wired src/server modules',
  check(ctx) {
    const out: string[] = []
    for (const logical of WIRED) {
      const rel = ctx.canonical(logical)
      const text = ctx.read(rel).toLowerCase()
      for (const token of FORBIDDEN)
        if (text.includes(token.toLowerCase()))
          out.push(`${rel} contains benchmark literal '${token}'`)
    }
    return out
  },
  fixtures: {
    clean: Object.fromEntries(WIRED.map(rel => [rel, 'export const origin = new URL(input)\n'])),
    violating: Object.fromEntries(WIRED.map(rel => [rel, `const host = '${FORBIDDEN[4]}'\n`])),
  },
}
