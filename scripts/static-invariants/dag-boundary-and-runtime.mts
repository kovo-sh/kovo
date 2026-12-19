/**
 * Boundary/runtime downward DAG (Council 15 Phase 2B), migrated from `tests/dag-boundary-and-runtime.test.ts`:
 *
 * - `boundary/custody/principal.ts` imports no runtime/orchestration/engine/app module (persona privilege is
 *   classified through the boundary-owned `persona-privilege.ts`);
 * - the sandbox runtime (`runtime/sandbox/worker-backend.ts`) mounts the `kovo_verify` RPC root via a value import of
 *   the wire names in `core/ports/runtime-and-boundary.ts`;
 * - `core/ports/runtime-and-boundary.ts` imports only shared/core.
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const PRINCIPAL = 'src/server/boundary/custody/principal.ts'
const WORKER_BACKEND = 'src/server/runtime/sandbox/worker-backend.ts'
const WIRE_FILE = 'src/server/core/ports/runtime-and-boundary.ts'
const PRINCIPAL_UPWARD: ReadonlySet<string> = new Set(['runtime', 'orchestration', 'engine', 'app'])

interface CrossLayerEdge {
  readonly to: string
  readonly layer: string
  readonly typeOnly: boolean
}

function crossLayerEdges(ctx: RepoInvariantContext, file: string): CrossLayerEdge[] | string {
  const { layerOf } = ctx.layers()
  const from = layerOf(file)
  if (!from) return `${file} has no layer assignment`
  const out: CrossLayerEdge[] = []
  for (const e of ctx.imports(file)) {
    if (!e.resolved || !e.isLocal) continue
    const layer = layerOf(e.resolved)
    if (layer && layer !== from)
      out.push({ to: e.resolved, layer, typeOnly: e.kind === 'typeOnly' })
  }
  return out
}

const WIRE_OK = "export const VERIFY_RPC_ROOT = 'kovo_verify'\n"

export const invariant: RepoInvariant = {
  id: 'dag-boundary-and-runtime',
  description:
    'boundary/runtime downward DAG: principal.ts, worker-backend wire names, runtime-and-boundary port',
  check(ctx) {
    const out: string[] = []
    const principal = crossLayerEdges(ctx, PRINCIPAL)
    if (typeof principal === 'string') out.push(principal)
    else
      for (const e of principal)
        if (PRINCIPAL_UPWARD.has(e.layer)) out.push(`${PRINCIPAL} -> ${e.to} (${e.layer})`)
    const backend = crossLayerEdges(ctx, WORKER_BACKEND)
    if (typeof backend === 'string') out.push(backend)
    else if (!backend.some(e => !e.typeOnly && e.layer === 'core' && e.to === WIRE_FILE))
      out.push(`${WORKER_BACKEND} must value-import ${WIRE_FILE}`)
    const wire = crossLayerEdges(ctx, WIRE_FILE)
    if (typeof wire === 'string') out.push(wire)
    else
      for (const e of wire)
        if (e.layer !== 'shared' && e.layer !== 'core')
          out.push(`${WIRE_FILE} -> ${e.to} (${e.layer})`)
    return out
  },
  fixtures: {
    clean: {
      [PRINCIPAL]:
        "import { privilegeOf } from './persona-privilege.ts'\nexport const p = privilegeOf\n",
      'src/server/boundary/custody/persona-privilege.ts': 'export const privilegeOf = 1\n',
      [WORKER_BACKEND]:
        "import { VERIFY_RPC_ROOT } from '../../core/ports/runtime-and-boundary.ts'\nexport const r = VERIFY_RPC_ROOT\n",
      [WIRE_FILE]: WIRE_OK,
    },
    violating: {
      [PRINCIPAL]: "import { brief } from '../../orchestration/brief.ts'\nexport const p = brief\n",
      'src/server/orchestration/brief.ts': 'export const brief = 1\n',
      [WORKER_BACKEND]:
        "import type { X } from '../../core/ports/runtime-and-boundary.ts'\nexport type Y = X\n",
      [WIRE_FILE]: "import { run } from '../../engine/run.ts'\nexport type X = typeof run\n",
      'src/server/engine/run.ts': 'export const run = 1\n',
    },
  },
}
