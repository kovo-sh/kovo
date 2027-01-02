/** The `kind` of over-long files for single-read-diet-gate.mjs; a host without a parser asks a pool node (pool-op.mts). */
import { createRequire } from 'node:module'
import type { FileKind } from './file-kinds-op.mts'
import { type PoolOpAnswer, type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

const isKind = (v: unknown): v is FileKind => v === 'data-table' || v === 'code-module'

/** The kind of each of `files` (repo-relative, as they are on disk in `repo`), in order. */
export function askFileKinds(
  repo: string,
  files: readonly string[],
  ports: PoolOpPorts = poolOpPorts(),
): PoolOpAnswer<readonly FileKind[]> {
  if (files.length === 0) return { kind: 'answered', value: [] }
  return runPoolOp<readonly FileKind[]>(
    {
      label: 'file-kinds',
      script: 'scripts/lib/file-kinds-op.mts',
      input: files,
      repo,
      tree: 'worktree',
      refs: [],
      waitForCapacity: false,
      here: () =>
        (require('./file-kinds-op.mts') as typeof import('./file-kinds-op.mts')).classifyFiles(
          repo,
          files,
        ),
      decode: v => (Array.isArray(v) && v.length === files.length && v.every(isKind) ? v : null),
    },
    ports,
  )
}
