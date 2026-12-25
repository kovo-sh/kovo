/**
 * C38 W3-S0 leaf extraction boundary (static half of `tests/engine-contracts-boundary.test.ts`): surviving production
 * modules import no `option7-*` module, so the engine cutover can delete them; the shared contracts live in
 * `engine/engine-contracts.ts` / `engine/live-graph-types.ts`. The retired seed-surface ablation stays deleted and
 * `scripts/lib/cli-scan.ts` imports neither it nor the engine barrel (the CLI flag rejection stays a runtime test).
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DECOUPLED_MODULES = [
  'src/server/app/compose/compose-run.ts',
  'src/server/engine/live-egress.ts',
  'src/server/engine/engine-contracts.ts',
  'src/server/engine/live-graph-types.ts',
] as const
const SEED_SURFACE = 'src/server/engine/seed-surface.ts'
const CLI = 'scripts/lib/cli-scan.ts'
const ENGINE_BARREL = '../../src/server/engine/index.ts'
const SPECIFIER_RE =
  /(?:^|\n)\s*(?:import|export)\b[^'"]*?\bfrom\s+['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/g
const OPTION7 = /(?:^|\/)option7-[^/]*$/

/** Every static/dynamic import or re-export specifier in a TS source (module specifiers only, not prose). */
function importSpecifiers(source: string): string[] {
  return [...source.matchAll(SPECIFIER_RE)].map(m => (m[1] ?? m[2])!)
}

const CLEAN_MODULE = "import { x } from './engine-contracts.ts'\n"

export const invariant: RepoInvariant = {
  id: 'engine-contracts-boundary',
  description:
    'decoupled engine modules import no option7-* module; seed-surface and the engine barrel stay out of the CLI',
  check(ctx) {
    const out: string[] = []
    for (const rel of DECOUPLED_MODULES) {
      const specs = importSpecifiers(ctx.read(rel))
      if (specs.length === 0) out.push(`${rel}: expected at least one import specifier`)
      for (const s of specs) if (OPTION7.test(s)) out.push(`${rel} still imports ${s}`)
    }
    if (ctx.exists(SEED_SURFACE)) out.push(`${SEED_SURFACE} must stay deleted`)
    const cli = importSpecifiers(ctx.read(CLI))
    if (cli.some(s => s.endsWith('/seed-surface.ts')))
      out.push(`${CLI} must not import seed-surface`)
    if (cli.includes(ENGINE_BARREL)) out.push(`${CLI} must not import the engine barrel`)
    return out
  },
  fixtures: {
    clean: {
      ...Object.fromEntries(DECOUPLED_MODULES.map(rel => [rel, CLEAN_MODULE])),
      [CLI]: "import { parseCliArgs } from './cli-args.ts'\n",
    },
    violating: {
      ...Object.fromEntries(
        DECOUPLED_MODULES.map(rel => [rel, "import { run } from './option7-driver.ts'\n"]),
      ),
      [SEED_SURFACE]: 'export {}\n',
      [CLI]: `import { seed } from '../../src/server/engine/seed-surface.ts'\nimport * as e from '${ENGINE_BARREL}'\n`,
    },
  },
}
