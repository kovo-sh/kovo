/**
 * The Programmatic Tool Calling runtime is retired: a `LinuxWorkerBackend` session mounts no `/kovo-ptc` and carries no
 * PTC surface; its only host-owned dir is `/kovo-ipc`, removed with the container.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync } from 'node:fs'
import { PassThrough } from 'node:stream'
import { test } from 'node:test'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

/** Attached session CLI that only exits (on `kill`). */
function idleSession(): ChildProcess {
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    kill: () => child.emit('close', 0, null),
  })
  child.stdin.on('data', () => child.emit('close', 0, null))
  return child as unknown as ChildProcess
}

test('a session mounts only /kovo-ipc (no /kovo-ptc) and removes its host dir on close', async () => {
  const creates: string[][] = []
  const backend = new LinuxWorkerBackend({
    dockerRunner: async args => {
      if (args[1] === 'create') creates.push(args)
      return ''
    },
    sessionSpawner: idleSession,
  })
  const session = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000))
  const mounts = creates[0]!.filter((_, i, all) => all[i - 1] === '--mount')
  assert.equal(mounts.length, 1)
  const ipcDir = /^type=bind,source=([^,]+),target=\/kovo-ipc$/.exec(mounts[0]!)?.[1]
  assert.ok(ipcDir, `expected the /kovo-ipc mount, got ${mounts[0]}`)
  assert.equal(existsSync(ipcDir), true)
  assert.equal('ptcHostDir' in session, false)
  assert.equal('ptcExec' in session, false)

  await session.close()
  assert.equal(existsSync(ipcDir), false, 'the session host dir is removed with the container')
  await backend.close()
})
