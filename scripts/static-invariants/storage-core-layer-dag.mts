/**
 * Storage/core layer DAG (Council 15 Phase 1), static half of `tests/storage-core-layer-dag.test.ts` (the
 * one-binding re-export pins stay runtime tests there): `core/**` (including `core/ports`) imports only
 * `shared`/`core` as the layer map allows, and `receipt-export.ts` (app) never imports `ui`. The storage half of the
 * old suite (`storage/**` + `store.ts` add no upward edge) is `dag-storage-zero-upward`, which pins it strictly
 * (zero forbidden edges, no known-debt allowance).
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const CORE = 'src/server/core'
const LIFECYCLE_PORT = `${CORE}/ports/lifecycle.ts`
const RECEIPT_EXPORT = 'src/server/receipt-export.ts'

export const invariant: RepoInvariant = {
  id: 'storage-core-layer-dag',
  description: 'core/** imports only shared/core; receipt-export (app) never imports ui',
  check(ctx) {
    const { map, layerOf } = ctx.layers()
    const out: string[] = []
    const core = ctx.files(CORE).filter(rel => /\.tsx?$/.test(rel) && !rel.endsWith('.d.ts'))
    if (!core.includes(LIFECYCLE_PORT)) out.push(`${LIFECYCLE_PORT} is missing from core/`)
    for (const from of [...core, RECEIPT_EXPORT]) {
      const fromLayer = layerOf(from)
      const allow = fromLayer ? map.allow[fromLayer] : undefined
      if (!fromLayer || !allow) {
        out.push(`${from} has no layer assignment`)
        continue
      }
      for (const e of ctx.imports(from)) {
        if (!e.resolved || !e.isLocal) continue
        const to = layerOf(e.resolved)
        if (!to || to === fromLayer) continue
        if (from === RECEIPT_EXPORT && to !== 'ui') continue
        if (!allow.value.includes(to) && !(e.kind !== 'value' && allow.typeOnly.includes(to)))
          out.push(`${from} -> ${e.resolved} (${to})`)
      }
    }
    return out
  },
  fixtures: {
    clean: {
      [LIFECYCLE_PORT]: "import type { S } from '../../../shared/s.ts'\nexport type L = S\n",
      'src/shared/s.ts': 'export type S = 1\n',
      [RECEIPT_EXPORT]: "import { L } from './core/ports/lifecycle.ts'\nexport const r = L\n",
    },
    violating: {
      [LIFECYCLE_PORT]:
        "import { lifecycle } from '../../lifecycle.ts'\nexport const L = lifecycle\n",
      'src/server/lifecycle.ts': 'export const lifecycle = 1\n',
      [RECEIPT_EXPORT]:
        "import { parse } from '../components/curl-parser.ts'\nexport const r = parse\n",
      'src/components/curl-parser.ts': 'export const parse = 1\n',
    },
  },
}
