/**
 * The worker container without an engine: the limits and labels it is created with, and that a failed or aborted start, or an
 * abandoned `created` container, never outlives the operation that made it. The Docker CLI is a recorder here; the same rules
 * on real containers are in `v5-gate-worker-lifecycle.test.ts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'
import type { WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { withEnv } from './helpers/with-env.ts'

const job = () => ({ assignmentId: randomUUID(), files: [], command: 'true', outputs: [] as string[] })

type Call = { args: string[]; input?: string }

function stubDocker(handler: (args: string[], signal: AbortSignal) => Promise<string> | string) {
  const calls: Call[] = []
  const runner = async (args: string[], signal: AbortSignal, input?: string) => {
    calls.push({ args, input })
    return handler(args, signal)
  }
  return { calls, runner }
}

const isCmd = (call: Call, ...head: string[]) => head.every((h, i) => call.args[i] === h)
const rmTargets = (calls: Call[]) => calls
  .filter(c => isCmd(c, 'container', 'rm', '--force'))
  .flatMap(c => c.args.slice(3).filter(arg => !arg.startsWith('--')))

test('worker lifecycle: create succeeds but start fails -> the container is removed before the call rejects', async () => {
  const { calls, runner } = stubDocker(args => {
    if (isCmd({ args }, 'container', 'ls')) return ''
    if (isCmd({ args }, 'container', 'create')) return 'created'
    if (isCmd({ args }, 'container', 'start')) throw new Error('daemon refused to start the container')
    return ''
  })
  const backend = new LinuxWorkerBackend({ dockerRunner: runner })
  await assert.rejects(() => backend.run(job(), AbortSignal.timeout(5_000)), /refused to start/)
  const removed = rmTargets(calls)
  assert.equal(removed.length, 1, 'exactly one rm --force must target the failed container')
  assert.match(removed[0], /^kovo-[a-f0-9-]{36}$/)
})

test('worker lifecycle: abort during start -> finally removes the created container', async () => {
  const { calls, runner } = stubDocker((args, signal) => {
    if (isCmd({ args }, 'container', 'ls')) return ''
    if (isCmd({ args }, 'container', 'create')) return 'created'
    if (isCmd({ args }, 'container', 'start')) {
      return new Promise<string>((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true })
      })
    }
    return ''
  })
  const backend = new LinuxWorkerBackend({ dockerRunner: runner })
  await assert.rejects(() => backend.run(job(), AbortSignal.timeout(50)))
  assert.equal(rmTargets(calls).length, 1, 'an aborted startup must still remove the container')
})

test('worker lifecycle: created containers carry run, assignment, session and timestamp labels', async () => {
  const { calls, runner } = stubDocker(args => {
    if (isCmd({ args }, 'container', 'ls')) return ''
    if (isCmd({ args }, 'container', 'create')) return 'created'
    if (isCmd({ args }, 'container', 'start')) return JSON.stringify({ exitCode: 0, stdout: '', stderr: '', outputs: {} })
    return ''
  })
  const backend = new LinuxWorkerBackend({ runId: 'run-gate-v5', dockerRunner: runner })
  const raw = job()
  await backend.run(raw, AbortSignal.timeout(5_000))
  const create = calls.find(c => isCmd(c, 'container', 'create'))
  assert.ok(create, 'create was invoked')
  const labels = create!.args.flatMap((arg, i) => arg === '--label' ? [create!.args[i + 1]] : [])
  const get = (name: string) => labels.find(l => l.startsWith(name + '='))?.slice(name.length + 1)
  assert.equal(get('dev.kovo.run'), 'run-gate-v5')
  assert.equal(get('dev.kovo.assignment'), raw.assignmentId)
  assert.match(get('dev.kovo.session') ?? '', /^[a-f0-9-]{36}$/)
  assert.ok(Number(get('dev.kovo.created-at')) > 0)
})

test('worker lifecycle: ownerless backends reclaim stale created containers but spare in-flight ones', async () => {
  const staleName = 'kovo-' + randomUUID()
  const freshName = 'kovo-' + randomUUID()
  const staleId = 'a'.repeat(64)
  const freshId = 'b'.repeat(64)
  const now = Date.now()
  const rows = [
    `${staleId}\t${staleName}\t${now - 10 * 60_000}\t2026-11-22 02:00:00 -0800 PST`,
    `${freshId}\t${freshName}\t${now}\t2026-11-22 02:00:00 -0800 PST`,
  ].join('\n')
  const { calls, runner } = stubDocker(args => {
    if (isCmd({ args }, 'container', 'ls')) return rows
    return ''
  })
  const backend = new LinuxWorkerBackend({ dockerRunner: runner })
  await backend.reclaimInactive()
  const removed = rmTargets(calls)
  assert.deepEqual(removed, [staleId], 'only the aged created container is reclaimed')
  assert.ok(!removed.includes(freshId))
  assert.ok(!removed.includes(staleName), 'removal is by immutable id, not by name')
})

test('worker lifecycle: reclaim is idempotent and concurrent callers share one sweep', async () => {
  let lists = 0
  const { calls, runner } = stubDocker(args => {
    if (isCmd({ args }, 'container', 'ls')) {
      lists += 1
      return ''
    }
    return ''
  })
  const backend = new LinuxWorkerBackend({ dockerRunner: runner })
  await Promise.all([backend.reclaimInactive(), backend.reclaimInactive(), backend.reclaimInactive()])
  assert.equal(lists, 1, 'in-flight reclaim is coalesced')
  await backend.reclaimInactive()
  assert.equal(lists, 2, 'a later call sweeps again')
  assert.equal(rmTargets(calls).length, 0)
})

/** The image and the memory / process limits a worker is created with. */
async function createdWith(options?: WorkerSessionOptions) {
  const { calls, runner } = stubDocker(args =>
    isCmd({ args }, 'container', 'start') ? JSON.stringify({ exitCode: 0, stdout: '', stderr: '', outputs: {} }) : '')
  await new LinuxWorkerBackend({ dockerRunner: runner }).run(job(), AbortSignal.timeout(5_000), options)
  const create = calls.find(c => isCmd(c, 'container', 'create'))
  assert.ok(create, 'create was invoked')
  const flag = (name: string) => create.args[create.args.indexOf(name) + 1]
  return { image: create.args.at(-1), memory: flag('--memory'), swap: flag('--memory-swap'), pids: flag('--pids-limit') }
}

test('worker create: the pinned image with 1536m and 256 processes, and no request gets past 4096m and 384', async () => {
  await withEnv({ KOVO_WORKER_IMAGE: undefined }, async () => {
    const image = 'kovo-worker:v4'
    assert.deepEqual(await createdWith(), { image, memory: '1536m', swap: '1536m', pids: '256' })
    const greedy = await createdWith({ memoryMb: 1_000_000, pidsLimit: 1_000_000 })
    assert.deepEqual(greedy, { image, memory: '4096m', swap: '4096m', pids: '384' })
  })
})

test('npm run worker:build tags the image that a worker is created from', async t => {
  const { image } = await withEnv({ KOVO_WORKER_IMAGE: undefined }, () => createdWith())
  const bin = mkdtempSync(join(tmpdir(), 'kovo-worker-build-'))
  t.after(() => rmSync(bin, { recursive: true, force: true }))
  const log = join(bin, 'argv')
  // Stands in for the engine only: the npm script and the shell script behind it are the real ones.
  writeFileSync(join(bin, 'docker'), `#!/bin/sh\nprintf '%s\\n' "$@" > '${log}'\n`, { mode: 0o755 })
  const build = spawnSync('npm', ['run', 'worker:build'], {
    cwd: join(import.meta.dirname, '..'),
    env: { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH ?? ''}` },
    encoding: 'utf8',
  })
  assert.equal(build.status, 0, build.stderr)
  const argv = readFileSync(log, 'utf8').trim().split('\n')
  assert.equal(argv[0], 'build')
  const tags = argv.filter((_, i) => argv[i - 1] === '-t')
  assert.ok(image && tags.includes(image), `built ${tags.join(', ')}, but a worker starts ${image}`)
})
