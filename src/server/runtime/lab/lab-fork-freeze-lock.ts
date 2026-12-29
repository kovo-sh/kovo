/**
 * The cross-process lock of an `S_0` freeze (`layer: runtime`): two runs attached to one stack never pause the same
 * container at once, so neither can resume it under the other's copy. The lock is a kernel `flock` held by a child whose
 * stdin this process holds open: when this process dies, however it dies, the child reads EOF, exits, and the kernel
 * lets go. Lock files are keyed by the first byte of a container id, so a state dir holds at most 256 of them, ever.
 */
import { addAbortListener } from 'node:events'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { TeardownHost } from '../../core/fx/run-scope.ts'
import { spawnDisposable } from '../disposable-handles.ts'

/** Wait for `path`'s lock and hold it until `host` is disposed; an abort leaves the queue. */
async function holdLock(host: TeardownHost, path: string, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted()
  const argv = ['--no-fork', '--exclusive', path, 'sh', '-c', 'echo held; exec cat']
  const { child } = spawnDisposable(host, 'flock', argv, { stdio: ['pipe', 'pipe', 'pipe'] })
  let stderr = ''
  child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
  await new Promise<void>((resolve, reject) => {
    const aborted = addAbortListener(signal, () => reject(signal.reason))
    const settle = (end: () => void) => () => {
      aborted[Symbol.dispose]()
      end()
    }
    child.once('error', err => settle(() => reject(err))())
    child.once('close', code =>
      settle(() => reject(new Error(`flock ${path} exited ${code}: ${stderr.trim()}`)))(),
    )
    child.stdout?.once('data', settle(resolve))
  })
}

/** Run `body` holding the freeze lock of every container in `ids`, taken in one global order (so no two runs deadlock). */
export async function withFreezeLocks<T>(
  stateDir: string,
  ids: readonly string[],
  signal: AbortSignal,
  body: () => Promise<T>,
): Promise<T> {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  await using held = new AsyncDisposableStack()
  const shards = new Set(ids.map(id => Buffer.from(id, 'hex').readUInt8(0)))
  for (const shard of [...shards].sort((a, b) => a - b))
    await holdLock(held, join(stateDir, `s0-freeze-${shard}.lock`), signal)
  return await body()
}
