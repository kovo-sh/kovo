/**
 * Discovery forbidden-edge elimination (Council 15 Phase 2B), migrated from `tests/dag-discovery-misc.test.ts`:
 * `deterministic-engine.ts` types persona privileges with the shared `PersonaPrivilege` union instead of the kernel
 * `RoleName`; it imports no `kernel` / `orchestration` / `engine` / `app` module (value or type-only).
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ENGINE = 'src/server/discovery/detectors/deterministic-engine.ts'
const UPWARD: ReadonlySet<string> = new Set(['kernel', 'orchestration', 'engine', 'app'])

export const invariant: RepoInvariant = {
  id: 'dag-discovery-misc',
  description: 'discovery deterministic-engine imports no kernel/orchestration/engine/app module',
  check(ctx) {
    const { layerOf } = ctx.layers()
    const from = layerOf(ENGINE)
    if (!from) return [`${ENGINE} has no layer assignment`]
    const out: string[] = []
    for (const e of ctx.imports(ENGINE)) {
      if (!e.resolved || !e.isLocal) continue
      const to = layerOf(e.resolved)
      if (to && to !== from && UPWARD.has(to)) out.push(`${ENGINE} -> ${e.resolved} (${to})`)
    }
    return out
  },
  fixtures: {
    clean: {
      [ENGINE]:
        "import type { PersonaPrivilege } from '../../../shared/persona.ts'\nexport type P = PersonaPrivilege\n",
      'src/shared/persona.ts': "export type PersonaPrivilege = 'admin'\n",
    },
    violating: {
      [ENGINE]: "import type { RoleName } from '../../kernel/roles.ts'\nexport type P = RoleName\n",
      'src/server/kernel/roles.ts': "export type RoleName = 'admin'\n",
    },
  },
}
