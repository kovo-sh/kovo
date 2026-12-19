/**
 * Zero non-kernel `-> storage` / `runtime -> remediation` DAG (Council 15 Phase 2B final), static half of
 * `tests/dag-zero-nonkernel-storage.test.ts` (the port registrations stay runtime tests there):
 *
 * - the former forbidden-edge owners import no `storage/**` module by value and no `remediation/**` module;
 * - `core/ports/storage-boundary-ports.ts` is a `core` module importing only shared/core;
 * - the trimmed `store.ts` / `canary-broker.ts` facades stay within the 750-line ceiling.
 */
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PORT = 'src/server/core/ports/storage-boundary-ports.ts'
const STORE = 'src/server/store.ts'
const CANARY_BROKER = 'src/server/boundary/transport/canary-broker.ts'
/** The former forbidden-edge owners; none may import `storage/**` by value or `remediation/**`. */
const GUARDED_FILES = [
  'src/server/boundary/auth/persona-auth.ts',
  'src/server/boundary/custody/vault.ts',
  CANARY_BROKER,
  'src/server/boundary/transport/canary-broker-relay.ts',
  'src/server/discovery/audit/coverage-gaps.ts',
  'src/server/runtime/llm/model-settings.ts',
  'src/server/worker-session-reader.ts',
] as const
const FACADE_LINE_CEILING = 750

const leaf = (name: string): string => `export const ${name} = 1\n`

export const invariant: RepoInvariant = {
  id: 'dag-zero-nonkernel-storage',
  description:
    'former owners import no storage value / remediation module; storage-boundary port is a leaf; facades <= 750 lines',
  check(ctx) {
    const { layerOf } = ctx.layers()
    const out: string[] = []
    for (const file of GUARDED_FILES)
      for (const e of ctx.imports(file)) {
        if (!e.resolved || !e.isLocal) continue
        const layer = layerOf(e.resolved)
        if ((layer === 'storage' && e.kind !== 'typeOnly') || layer === 'remediation')
          out.push(`${file} -> ${e.resolved} (${layer})`)
      }
    if (layerOf(PORT) !== 'core') out.push(`${PORT} must be a core module`)
    for (const e of ctx.imports(PORT)) {
      if (!e.resolved || !e.isLocal) continue
      const to = layerOf(e.resolved) ?? ''
      if (to !== 'shared' && to !== 'core') out.push(`${PORT} -> ${e.resolved} (${to})`)
    }
    for (const file of [STORE, CANARY_BROKER]) {
      const lines = ctx.read(file).split('\n').length
      if (lines > FACADE_LINE_CEILING) out.push(`${file}: ${lines} lines > ${FACADE_LINE_CEILING}`)
    }
    return out
  },
  fixtures: {
    clean: {
      ...Object.fromEntries(GUARDED_FILES.map(f => [f, leaf('x')])),
      'src/server/boundary/custody/vault.ts':
        "import type { Row } from '../../storage/rows.ts'\nexport type V = Row\n",
      'src/server/storage/rows.ts': 'export type Row = 1\n',
      [PORT]: leaf('port'),
      [STORE]: leaf('Store'),
    },
    violating: {
      ...Object.fromEntries(GUARDED_FILES.map(f => [f, leaf('x')])),
      'src/server/boundary/custody/vault.ts':
        "import { rows } from '../../storage/rows.ts'\nexport const v = rows\n",
      'src/server/storage/rows.ts': leaf('rows'),
      'src/server/worker-session-reader.ts':
        "import { gh } from './remediation/gh.ts'\nexport const r = gh\n",
      'src/server/remediation/gh.ts': leaf('gh'),
      [PORT]: "import { app } from '../../app/app.ts'\nexport const port = app\n",
      'src/server/app/app.ts': leaf('app'),
      [STORE]: 'export const Store = 1\n'.repeat(FACADE_LINE_CEILING + 1),
    },
  },
}
