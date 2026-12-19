/**
 * Remediation -> kernel and verify -> orchestration/worker DAG (Council 15 Phase 2B), static half of
 * `tests/dag-remediation-and-verify.test.ts` (the facade's kernel handoff binding stays a runtime test there):
 *
 * - `remediation/patch-workflow*.ts` keeps only type-only kernel edges (kernel primitives arrive through the
 *   verify-layer `patchRetestKernel` handoff);
 * - `verify/inline/exec-verify*.ts` adds no orchestration/worker/engine/app/remediation edge beyond the down-only
 *   residual pin;
 * - `core/ports/remediation-and-verify.ts` imports only shared/core.
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const REMEDIATION = 'src/server/remediation'
const INLINE_VERIFY = 'src/server/verify/inline'
const PORT = 'src/server/core/ports/remediation-and-verify.ts'
const VERIFY_UPWARD: ReadonlySet<string> = new Set([
  'orchestration',
  'worker',
  'engine',
  'app',
  'remediation',
])
/** Known residual edges outside the stream's lease (down-only: remove entries as they are inverted). */
const RESIDUAL_UPWARD_EDGES: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  [`${INLINE_VERIFY}/exec-verify.ts`, new Set(['src/server/orchestration/exec-exchange.ts'])],
])

interface Edge {
  readonly to: string
  readonly layer: string
  readonly typeOnly: boolean
}

function crossLayerEdges(ctx: RepoInvariantContext, file: string, out: string[]): Edge[] {
  const { layerOf } = ctx.layers()
  const from = layerOf(file)
  if (!from) {
    out.push(`${file} has no layer assignment`)
    return []
  }
  const edges: Edge[] = []
  for (const e of ctx.imports(file)) {
    if (!e.resolved || !e.isLocal) continue
    const layer = layerOf(e.resolved)
    if (layer && layer !== from)
      edges.push({ to: e.resolved, layer, typeOnly: e.kind === 'typeOnly' })
  }
  return edges
}

const siblings = (ctx: RepoInvariantContext, dir: string, prefix: string): string[] =>
  ctx
    .list(dir)
    .filter(f => f.startsWith(prefix) && f.endsWith('.ts'))
    .map(f => `${dir}/${f}`)

export const invariant: RepoInvariant = {
  id: 'dag-remediation-and-verify',
  description:
    'patch-workflow keeps type-only kernel edges; exec-verify adds no upward edge; remediation-and-verify port is leaf',
  check(ctx) {
    const out: string[] = []
    const workflow = siblings(ctx, REMEDIATION, 'patch-workflow')
    if (workflow.length < 10)
      out.push(`expected >= 10 patch-workflow modules, got ${workflow.length}`)
    for (const file of workflow)
      for (const e of crossLayerEdges(ctx, file, out))
        if (e.layer === 'kernel' && !e.typeOnly) out.push(`${file} -> ${e.to} (kernel value edge)`)
    for (const file of siblings(ctx, INLINE_VERIFY, 'exec-verify')) {
      const allowed = RESIDUAL_UPWARD_EDGES.get(file) ?? new Set<string>()
      for (const e of crossLayerEdges(ctx, file, out))
        if (VERIFY_UPWARD.has(e.layer) && !allowed.has(e.to))
          out.push(`${file} -> ${e.to} (${e.layer})`)
    }
    for (const e of crossLayerEdges(ctx, PORT, out))
      if (e.layer !== 'shared') out.push(`${PORT} -> ${e.to} (${e.layer})`)
    return out
  },
  fixtures: {
    clean: {
      ...Object.fromEntries(
        Array.from({ length: 10 }, (_, i) => [
          `${REMEDIATION}/patch-workflow-s${i}.ts`,
          "import type { V } from '../kernel/v.ts'\nexport type W = V\n",
        ]),
      ),
      'src/server/kernel/v.ts': 'export type V = 1\n',
      [`${INLINE_VERIFY}/exec-verify.ts`]:
        "import { x } from '../../orchestration/exec-exchange.ts'\nexport const v = x\n",
      'src/server/orchestration/exec-exchange.ts': 'export const x = 1\n',
      [PORT]: "import type { S } from '../../../shared/s.ts'\nexport type P = S\n",
      'src/shared/s.ts': 'export type S = 1\n',
    },
    violating: {
      [`${REMEDIATION}/patch-workflow.ts`]:
        "import { v } from '../kernel/v.ts'\nexport const w = v\n",
      'src/server/kernel/v.ts': 'export const v = 1\n',
      [`${INLINE_VERIFY}/exec-verify-replay.ts`]:
        "import type { Board } from '../../orchestration/board.ts'\nexport type B = Board\n",
      'src/server/orchestration/board.ts': 'export type Board = 1\n',
      [PORT]: "import type { Board } from '../../orchestration/board.ts'\nexport type P = Board\n",
    },
  },
}
