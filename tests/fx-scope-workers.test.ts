/**
 * fx-1: `RunScope` LIFO teardown for worker sessions: `LinuxWorkerBackend` session handles implement
 * `[Symbol.asyncDispose]` (idempotent `close()`), so `RunScope.use` reaps the worker container (hermetic fake docker +
 * spawner) when the scope body throws.
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import { RunScope } from '../src/server/core/fx/index.ts'
import { LinuxWorkerBackend, type DockerRunner, type WorkerSession } from '../src/server/runtime/sandbox/worker-backend.ts'

function hermeticDocker() {
  const states = new Map<string, string>()
  const removed: string[] = []
  const runner: DockerRunner = async args => {
    const verb = args[0] === 'container' ? args[1] : args[0]
    if (verb === 'create') { states.set(args[args.indexOf('--name') + 1]!, 'created'); return '' }
    if (verb === 'inspect') return `${states.get(args[args.length - 1]!) ?? 'missing'}\n`
    if (verb === 'rm') { for (const a of args.slice(2)) if (!a.startsWith('-')) { states.delete(a); removed.push(a) } return '' }
    return ''
  }
  const started: string[] = []
  const spawner = (name: string): ChildProcess => {
    started.push(name)
    const child = new EventEmitter() as EventEmitter & { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough; kill: () => boolean }
    child.stdin = new PassThrough(); child.stdout = new PassThrough(); child.stderr = new PassThrough()
    let exited = false
    child.kill = () => { if (!exited) { exited = true; child.emit('close', 0) } return true }
    return child as unknown as ChildProcess
  }
  return { runner, spawner, started, removed }
}

describe('fx-1 worker session handles', () => {
  it('RunScope.use reaps a LinuxWorkerBackend session (container removed) when the body throws; dispose is idempotent', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fx1-worker-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const docker = hermeticDocker()
    const backend = new LinuxWorkerBackend({ workspace: { id: 'ws-fx1', directory: root }, cell: 'fx1-cell', dockerRunner: docker.runner, sessionSpawner: docker.spawner })
    t.after(() => backend.closeWarmPool())
    let session: WorkerSession | undefined
    await assert.rejects(RunScope.run(async scope => {
      session = await scope.acquire(() => backend.openSession('fx1-assignment', scope.signal), s => s.close())
      assert.equal(typeof session[Symbol.asyncDispose], 'function', 'leased worker sessions are AsyncDisposable')
      throw new Error('specialist failed')
    }), /specialist failed/)
    assert.equal(docker.started.length, 1)
    assert.ok(docker.removed.includes(docker.started[0]!), 'the worker container is removed on scope disposal')
    const removedCount = docker.removed.length
    await session![Symbol.asyncDispose]!()
    await session!.close()
    assert.equal(docker.removed.length, removedCount, 'asyncDispose / close after teardown are no-ops')
    await assert.rejects(session!.shellExec!({ command: 'true' }, new AbortController().signal), /closed/)
  })

  it('`await using` disposes a LinuxWorkerBackend session directly', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-fx1-worker-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const docker = hermeticDocker()
    const backend = new LinuxWorkerBackend({ workspace: { id: 'ws-fx1b', directory: root }, cell: 'fx1b-cell', dockerRunner: docker.runner, sessionSpawner: docker.spawner })
    t.after(() => backend.closeWarmPool())
    {
      await using session = (await backend.openSession('fx1b-assignment', new AbortController().signal)) as WorkerSession & AsyncDisposable
      assert.ok(session)
    }
    assert.ok(docker.removed.includes(docker.started[0]!))
  })
})
