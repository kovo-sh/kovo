/**
 * Runtime -> verify inversion + worker-backend split (Council 15 Phase 2B Final), static half of
 * `tests/dag-zero-nonkernel-runtime.test.ts` (the one-binding re-export pins stay runtime tests there):
 *
 * - the runtime layer (`runtime/agent/agent-prompts.ts`, `runtime/sandbox/worker-backend*.ts`) imports no
 *   verify-layer module the layer map forbids: the inline `kovo_verify` script normalizer is ONE core primitive
 *   (`core/ports/runtime-execution-ports.ts`);
 * - the `worker-backend.ts` facade stays <= 750 lines.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SANDBOX = 'src/server/runtime/sandbox'
const AGENT_PROMPTS = 'src/server/runtime/agent/agent-prompts.ts'
const FACADE = `${SANDBOX}/worker-backend.ts`
const FACADE_LINE_CEILING = 750

export const invariant: RepoInvariant = {
  id: 'dag-zero-nonkernel-runtime',
  description:
    'agent prompts and the worker backend import no verify module; worker-backend.ts <= 750 lines',
  check(ctx) {
    const { map, layerOf } = ctx.layers()
    const out: string[] = []
    const backend = ctx
      .list(SANDBOX)
      .filter(f => f.startsWith('worker-backend') && f.endsWith('.ts'))
      .map(f => `${SANDBOX}/${f}`)
    for (const from of [AGENT_PROMPTS, ...backend]) {
      const fromLayer = layerOf(from)
      const allow = fromLayer ? map.allow[fromLayer] : undefined
      if (!fromLayer || !allow) {
        out.push(`${from} has no layer assignment`)
        continue
      }
      for (const e of ctx.imports(from)) {
        if (!e.resolved || !e.isLocal || layerOf(e.resolved) !== 'verify') continue
        if (
          !allow.value.includes('verify') &&
          !(e.kind !== 'value' && allow.typeOnly.includes('verify'))
        )
          out.push(`${from} -> ${e.resolved} (verify)`)
      }
    }
    const lines = ctx.read(FACADE).trimEnd().split('\n').length
    if (lines > FACADE_LINE_CEILING) out.push(`${FACADE}: ${lines} lines > ${FACADE_LINE_CEILING}`)
    return out
  },
  fixtures: {
    clean: {
      [AGENT_PROMPTS]:
        "import { prepareVerifyScript } from '../../core/ports/runtime-execution-ports.ts'\nexport const p = prepareVerifyScript\n",
      'src/server/core/ports/runtime-execution-ports.ts': 'export const prepareVerifyScript = 1\n',
      [FACADE]: "export { isOwnerPidAlive } from './worker-backend-owner.ts'\n",
      [`${SANDBOX}/worker-backend-owner.ts`]: 'export const isOwnerPidAlive = 1\n',
    },
    violating: {
      [AGENT_PROMPTS]:
        "import { prepareVerifyScript } from '../../verify/verify-runner.ts'\nexport const p = prepareVerifyScript\n",
      'src/server/verify/verify-runner.ts': 'export const prepareVerifyScript = 1\n',
      [FACADE]: 'export const x = 1\n'.repeat(FACADE_LINE_CEILING + 1),
    },
  },
}
