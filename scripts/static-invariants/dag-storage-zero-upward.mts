/**
 * Storage zero-upward DAG (Council 15 Phase 2B), static half of `tests/dag-storage-zero-upward.test.ts` (the
 * re-export identity and moved-primitive behaviour stay runtime tests there): `storage/**` and the flat `store.ts`
 * facade import nothing above `storage` (no `app`, `orchestration`, `boundary` or `verify` edge, value or type-only,
 * beyond the layer map's `allow.storage`), and the storage-upward port is a `core` module.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const STORAGE_DIR = 'src/server/storage'
const FACADE = 'src/server/store.ts'
const PORT = 'src/server/core/ports/storage-upward.ts'

export const invariant: RepoInvariant = {
  id: 'dag-storage-zero-upward',
  description: 'storage/** and store.ts import nothing above storage; storage-upward port is core',
  check(ctx) {
    const { map, layerOf } = ctx.layers()
    const allow = map.allow.storage
    if (!allow) return ['layer map has no storage allow-list']
    const out: string[] = []
    const files = ctx
      .files(STORAGE_DIR)
      .filter(rel => /\.tsx?$/.test(rel) && !rel.endsWith('.d.ts'))
    for (const from of [...files, FACADE]) {
      if (layerOf(from) !== 'storage') out.push(`${from} is not in the storage layer`)
      for (const e of ctx.imports(from)) {
        if (!e.resolved || !e.isLocal) continue
        const to = layerOf(e.resolved)
        if (!to || to === 'storage') continue
        const ok = allow.value.includes(to) || (e.kind !== 'value' && allow.typeOnly.includes(to))
        if (!ok) out.push(`${from} -> ${e.resolved} (${to})`)
      }
    }
    if (layerOf(PORT) !== 'core') out.push(`${PORT} must be a core module`)
    return out
  },
  fixtures: {
    clean: {
      [`${STORAGE_DIR}/repos/runs.ts`]:
        "import { checkCoverage } from '../../core/ports/storage-upward.ts'\nexport const c = checkCoverage\n",
      [FACADE]: "import { c } from './storage/repos/runs.ts'\nexport const s = c\n",
      [PORT]: 'export const checkCoverage = 1\n',
    },
    violating: {
      [`${STORAGE_DIR}/repos/runs.ts`]:
        "import type { Brief } from '../../orchestration/brief.ts'\nexport type B = Brief\n",
      'src/server/orchestration/brief.ts': 'export type Brief = 1\n',
      [FACADE]: "import { app } from './app/compose.ts'\nexport const s = app\n",
      'src/server/app/compose.ts': 'export const app = 1\n',
      [PORT]: 'export const checkCoverage = 1\n',
    },
  },
}
