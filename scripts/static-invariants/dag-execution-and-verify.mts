/**
 * Execution / exec-verify layer DAG (Council 15 Phase 2B), static half of `tests/dag-execution-and-verify.test.ts`
 * (the re-export identity and flat-facade helper pins stay runtime tests there):
 *
 * - the `Execution` scheduler (`execution.ts` + its `orchestration/execution-*` helper modules) adds no edge the
 *   layer map forbids (never the confirmation kernel or `lifecycle.ts`); residual upward edges outside the stream's
 *   lease are pinned down-only (a new one fails, an inverted one must be deleted from the pin);
 * - the inline verifier (`verify/inline/exec-verify*.ts`) never imports `orchestration`.
 */
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ORCHESTRATION = 'src/server/orchestration'
const INLINE_VERIFY = 'src/server/verify/inline'
const EXECUTION = 'src/server/execution.ts'
const EXCHANGE = `${INLINE_VERIFY}/exec-verify-exchange.ts`
/**
 * Residual upward edges whose fix is outside the stream's lease (down-only: delete entries as they invert).
 * `new Execution(store)` defaults its runtime through `getAppRuntime()`, and dozens of suites construct it without
 * loading `app-runtime.ts`, so a register-on-load port would silently change their wiring.
 */
const RESIDUAL_UPWARD_EDGES: readonly string[] = [`${EXECUTION} -> src/server/app-runtime.ts`]

const siblings = (ctx: RepoInvariantContext, dir: string, prefix: string): string[] =>
  ctx
    .list(dir)
    .filter(f => f.startsWith(prefix) && f.endsWith('.ts'))
    .map(f => `${dir}/${f}`)

/** Cross-layer edges the layer map forbids (value edges need `allow.value`; type-only may use `allow.typeOnly`). */
function forbiddenEdges(ctx: RepoInvariantContext, files: readonly string[]): string[] {
  const { map, layerOf } = ctx.layers()
  const out: string[] = []
  for (const from of files) {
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
      if (!allow.value.includes(to) && !(e.kind !== 'value' && allow.typeOnly.includes(to)))
        out.push(`${from} -> ${e.resolved}`)
    }
  }
  return out.sort()
}

export const invariant: RepoInvariant = {
  id: 'dag-execution-and-verify',
  description:
    'Execution facade + helper modules add no upward edge; inline verifier never imports orchestration',
  check(ctx) {
    const out: string[] = []
    const execution = [EXECUTION, ...siblings(ctx, ORCHESTRATION, 'execution-')]
    if (execution.length < 7)
      out.push(`expected the execution facade + >= 6 helper modules, got ${execution.length}`)
    const edges = forbiddenEdges(ctx, execution)
    for (const e of edges) if (!RESIDUAL_UPWARD_EDGES.includes(e)) out.push(`new upward edge ${e}`)
    for (const e of RESIDUAL_UPWARD_EDGES)
      if (!edges.includes(e)) out.push(`residual edge ${e} inverted: delete it from the pin`)
    const verify = siblings(ctx, INLINE_VERIFY, 'exec-verify')
    if (!verify.includes(EXCHANGE)) out.push(`${EXCHANGE} is missing`)
    for (const e of forbiddenEdges(ctx, verify)) out.push(`inline verifier edge ${e}`)
    return out
  },
  fixtures: {
    clean: {
      [EXECUTION]:
        "import { getAppRuntime } from './app-runtime.ts'\nexport const r = getAppRuntime\n",
      'src/server/app-runtime.ts': 'export const getAppRuntime = 1\n',
      ...Object.fromEntries(
        ['contract', 'grants', 'lanes', 'liveness', 'scheduling', 'wake'].map(n => [
          `${ORCHESTRATION}/execution-${n}.ts`,
          'export const x = 1\n',
        ]),
      ),
      [EXCHANGE]: 'export const ExecServiceModule = 1\n',
    },
    violating: {
      [EXECUTION]:
        "import { getAppRuntime } from './app-runtime.ts'\nimport { k } from './kernel/k.ts'\nexport const r = [getAppRuntime, k]\n",
      'src/server/app-runtime.ts': 'export const getAppRuntime = 1\n',
      'src/server/kernel/k.ts': 'export const k = 1\n',
      [`${ORCHESTRATION}/execution-wake.ts`]: 'export const x = 1\n',
      [EXCHANGE]:
        "import { board } from '../../orchestration/board.ts'\nexport const ExecServiceModule = board\n",
      [`${ORCHESTRATION}/board.ts`]: 'export const board = 1\n',
    },
  },
}
