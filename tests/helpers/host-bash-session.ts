/**
 * A worker container played by a real host `bash` (test helper: no Docker). Every path a reviewer container has is
 * substituted by a host directory: its two read-only mounts, and its own `/tmp`, `/dev/shm`, `/kovo-ipc` and `/proc`, so a
 * command that empties or inspects one never reaches the host's. Output past the inline ceiling spills as in the worker.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import type {
  WorkerSession,
  WorkerSessionOptions,
} from '../../src/server/runtime/sandbox/worker-backend.ts'
import { createShellExecRunner } from '../../worker/shell-exec.ts'
import { STORE_SCRATCH_ROOT } from './store-scratch-root.ts'
import { stubWorkerSession } from './worker-backend-stub.ts'

export interface HostBashSession {
  readonly session: WorkerSession
  /** Every command line the container was sent, as sent. */
  readonly commands: readonly string[]
  /** The host directory behind the container's `path` (`/tmp`, `/proc`, ...). */
  readonly dirOf: (path: '/tmp' | '/dev/shm' | '/kovo-ipc' | '/proc') => string
  readonly closed: () => boolean
}

export function hostBashSession(t: TestContext, options: WorkerSessionOptions): HostBashSession {
  const { reposDir, sharedDir } = options
  assert.ok(reposDir && sharedDir)
  const root = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-bash-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const own = { '/tmp': 'tmp', '/dev/shm': 'shm', '/kovo-ipc': 'ipc', '/proc': 'proc' } as const
  const dirOf: HostBashSession['dirOf'] = path => join(root, own[path])
  for (const name of Object.values(own)) mkdirSync(join(root, name))
  const mounts = new Map([
    ['/repos', reposDir],
    ['/kovo-shared', sharedDir],
    ...(['/tmp', '/dev/shm', '/kovo-ipc', '/proc'] as const).map(p => [p, dirOf(p)] as const),
  ])
  // One pass, whole path segments only: a host path is never rewritten again.
  const inHost = (text: string): string =>
    text.replace(
      /(?<![\w./-])(\/repos|\/kovo-shared|\/tmp|\/dev\/shm|\/kovo-ipc|\/proc)(?![\w.-])/g,
      m => mounts.get(m)!,
    )
  const shell = createShellExecRunner({ scratchDir: join(dirOf('/tmp'), 'kovo-scratch') })
  const commands: string[] = []
  let closed = false
  const session = stubWorkerSession({
    shellExec: async ({ command, timeoutMs, maxInlineBytes }, signal) => {
      signal.throwIfAborted()
      commands.push(command)
      const PATH = `${dirname(process.execPath)}:/usr/bin:/bin`
      const r = await shell({
        command: inHost(command),
        cwd: reposDir,
        env: { PATH },
        ...(timeoutMs === undefined ? {} : { timeoutMs }),
        ...(maxInlineBytes === undefined ? {} : { maxInlineBytes }),
      })
      if (!r.truncated) return r
      return { ...r, outputPath: r.outputPath.replace(dirOf('/tmp'), '/tmp') }
    },
    close: async () => void (closed = true),
  })
  return { session, commands, dirOf, closed: () => closed }
}
