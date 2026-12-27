/**
 * Boundary -> storage DAG (Council 15 Phase 2B), static half of `tests/dag-boundary-to-storage.test.ts` (the
 * compile-time port contract and the vault-scoped persona reads stay there): boundary modules (persona custody/auth,
 * the canary broker, broker session isolation, tier-3 approval grants) name the storage facade only through the
 * structural `core/ports/boundary-storage.ts` views, never a `storage` module (value or type-only; the residual
 * value-edge pin is empty), and that port is a `core` module importing only shared/core.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PORT = 'src/server/core/ports/boundary-storage.ts'
const FAMILIES: ReadonlyArray<readonly [string, RegExp]> = [
  [
    'src/server/boundary/auth',
    /^(?:browser-session-auth|broker-session-keys|persona-auth)[\w-]*\.ts$/,
  ],
  ['src/server/boundary/custody', /^vault[\w-]*\.ts$/],
  ['src/server/boundary/transport', /^canary-broker[\w-]*\.ts$/],
]
const SINGLES = ['src/server/broker-session-isolation.ts', 'src/server/tier3-approval.ts'] as const
/** The split families are discovered, not listed: a collapse back to a few files is drift. */
const MIN_FILES = 20
const LEAF_FAMILIES = {
  'src/server/boundary/auth/persona-auth.ts': 'export const auth = 1\n',
  'src/server/boundary/transport/canary-broker.ts': 'export const broker = 1\n',
}

export const invariant: RepoInvariant = {
  id: 'dag-boundary-to-storage',
  description:
    'boundary modules carry no storage edge; boundary-storage port is a shared/core leaf',
  check(ctx) {
    const { layerOf } = ctx.layers()
    const out: string[] = []
    const files = [
      ...FAMILIES.flatMap(([dir, re]) =>
        ctx
          .list(dir)
          .filter(n => re.test(n))
          .map(n => `${dir}/${n}`),
      ),
      ...SINGLES,
    ]
    if (files.length < MIN_FILES)
      out.push(`expected >= ${MIN_FILES} boundary files, got ${files.length}`)
    for (const file of files)
      for (const e of ctx.imports(file))
        if (e.resolved && e.isLocal && layerOf(e.resolved) === 'storage')
          out.push(
            `${file} -> ${e.resolved} (${e.kind}): name the boundary-storage port instead of storage`,
          )
    if (layerOf(PORT) !== 'core') out.push(`${PORT} must be a core module`)
    for (const e of ctx.imports(PORT)) {
      if (!e.resolved || !e.isLocal) continue
      const to = layerOf(e.resolved) ?? ''
      if (to !== 'shared' && to !== 'core') out.push(`${PORT} -> ${e.resolved} (${to})`)
    }
    return out
  },
  fixtures: {
    clean: {
      ...LEAF_FAMILIES,
      ...Object.fromEntries(
        Array.from({ length: 16 }, (_, i) => [
          `src/server/boundary/custody/vault-part${i}.ts`,
          "import type { BoundaryStore } from '../../core/ports/boundary-storage.ts'\nexport type S = BoundaryStore\n",
        ]),
      ),
      [SINGLES[0]]: 'export const iso = 1\n',
      [SINGLES[1]]: 'export const grant = 1\n',
      [PORT]: 'export type BoundaryStore = { id: string }\n',
    },
    violating: {
      ...LEAF_FAMILIES,
      'src/server/boundary/custody/vault.ts':
        "import type { Run } from '../../storage/runs.ts'\nexport type R = Run\n",
      'src/server/storage/runs.ts': 'export type Run = 1\n',
      [SINGLES[0]]: 'export const iso = 1\n',
      [SINGLES[1]]: "import { runs } from './storage/repos.ts'\nexport const g = runs\n",
      'src/server/storage/repos.ts': 'export const runs = 1\n',
      [PORT]: "import { Store } from '../../store.ts'\nexport const S = Store\n",
      'src/server/store.ts': 'export const Store = 1\n',
    },
  },
}
