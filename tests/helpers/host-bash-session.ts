/**
 * A worker container played by a real host `bash` (test helper: no Docker). Every path a reviewer container has is
 * substituted by a host directory: its two read-only mounts, and its own `/tmp`, `/dev/shm`, `/kovo-ipc` and `/proc`, so a
 * command that empties or inspects one never reaches the host's. The builtin relay's shims are played by copies whose
 * paths are substituted too, and reach its socket through a short link (`sun_path`). Output past the inline ceiling spills as in the worker.
 * The container's GNU `find` is played by the host's, which on macOS has no `-writable`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { RELAY_DIRNAME } from '../../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import type {
  WorkerSession,
  WorkerSessionOptions,
} from '../../src/server/runtime/sandbox/worker-backend.ts'
import { createShellExecRunner } from '../../worker/shell-exec.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { stubWorkerSession } from './worker-backend-stub.ts'

/** `-writable` in words every `find` knows: both ask `access(2)`. */
const FIND = `#!/bin/bash
args=()
for arg in "$@"; do
  if [ "$arg" = -writable ]; then args+=(-exec test -w {} ';'); else args+=("$arg"); fi
done
exec /usr/bin/find "\${args[@]}"
`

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
  const root = storeScratchDir('kovo-bash-')
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const own = { '/tmp': 'tmp', '/dev/shm': 'shm', '/kovo-ipc': 'ipc', '/proc': 'proc' } as const
  const dirOf: HostBashSession['dirOf'] = path => join(root, own[path])
  for (const name of Object.values(own)) mkdirSync(join(root, name))
  // The mounts a command can write, as the container's kernel lists them.
  const writable = (['/tmp', '/dev/shm', '/kovo-ipc'] as const).map(
    p => `tmpfs ${dirOf(p)} tmpfs rw 0 0\n`,
  )
  writeFileSync(join(dirOf('/proc'), 'mounts'), writable.join(''))
  const plane = join(root, 'p')
  symlinkSync(sharedDir, plane)
  const shims = join(root, 'bin')
  mkdirSync(shims)
  const mounts = new Map([
    ['/repos', reposDir],
    ['/kovo-shared', sharedDir],
    [`/kovo-shared/${RELAY_DIRNAME}/bin`, shims],
    ...(['/tmp', '/dev/shm', '/kovo-ipc', '/proc'] as const).map(p => [p, dirOf(p)] as const),
  ])
  // One pass, whole path segments only: a host path is never rewritten again.
  const inHost = (text: string): string =>
    text.replace(
      /(?<![\w./-])(\/repos|\/kovo-shared\/\.kovo-relay\/bin|\/kovo-shared|\/tmp|\/dev\/shm|\/kovo-ipc|\/proc)(?![\w.-])/g,
      m => mounts.get(m)!,
    )
  const relayBin = join(sharedDir, RELAY_DIRNAME, 'bin')
  for (const name of readdirSync(relayBin)) {
    const shim = readFileSync(join(relayBin, name), 'utf8').replaceAll('/kovo-shared', plane)
    writeFileSync(join(shims, name), shim, { mode: 0o755 })
  }
  const tools = join(root, 'tools')
  mkdirSync(tools)
  writeFileSync(join(tools, 'find'), FIND, { mode: 0o755 })
  const shell = createShellExecRunner({ scratchDir: join(dirOf('/tmp'), 'kovo-scratch') })
  const commands: string[] = []
  let closed = false
  const session = stubWorkerSession({
    shellExec: async ({ command, timeoutMs, maxInlineBytes }, signal) => {
      signal.throwIfAborted()
      commands.push(command)
      const PATH = `${tools}:${dirname(process.execPath)}:/usr/bin:/bin`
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
