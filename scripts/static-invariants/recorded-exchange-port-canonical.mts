/**
 * Recorded-exchange core port (static half of `tests/recorded-exchange-port-canonical.test.ts`; table totality and
 * the duplicate-key scanner stay runtime tests there): the live engine importers and the verify role-premise
 * projection import `core/ports/recorded-exchange.ts` (the only effect-field table) and never a legacy compiler /
 * live-verifier module.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PORT = 'core/ports/recorded-exchange.ts'
const LIVE_IMPORTERS = [
  'src/server/engine/exchange-custody-helpers.ts',
  'src/server/engine/live-role-denial-ledger.ts',
  'src/server/engine/live-seam-helpers.ts',
  'src/server/verify/inline/role-premise-projection.ts',
] as const
const LEGACY = ['trace-proof-compiler', 'live-tenancy-verifier.ts'] as const

export const invariant: RepoInvariant = {
  id: 'recorded-exchange-port-canonical',
  description:
    'live recorded-exchange importers read the core port, never a legacy compiler / live-verifier module',
  check(ctx) {
    const out: string[] = []
    for (const rel of LIVE_IMPORTERS) {
      const imports = ctx
        .read(rel)
        .split('\n')
        .filter(l => l.startsWith('import') || l.startsWith('} from'))
      if (!imports.some(l => l.includes(PORT))) out.push(`${rel} must import the core port ${PORT}`)
      for (const legacy of LEGACY)
        if (imports.some(l => l.includes(legacy))) out.push(`${rel} must not import ${legacy}`)
    }
    return out
  },
  fixtures: {
    clean: Object.fromEntries(
      LIVE_IMPORTERS.map(rel => [rel, `import { DEFAULT_EFFECT_FIELD } from '../../${PORT}'\n`]),
    ),
    violating: Object.fromEntries(
      LIVE_IMPORTERS.map(rel => [
        rel,
        "import {\n  scan,\n} from '../compiler/trace-proof-compiler.ts'\n",
      ]),
    ),
  },
}
