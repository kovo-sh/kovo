/**
 * Process-exit reaping: a real process holding two active lab runs is ended by each signal (and by a plain exit)
 * against a PATH-shimmed engine CLI, plus the owner-reap predicate and the non-blocking first-open sweep.
 */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  bindLabSignalHooks,
  removeContainersSync,
} from '../src/server/runtime/sandbox/sandbox-exit-hooks.ts'
import { LAB_DOCKER_ARGV_BATCH_SIZE } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { isOwnerReapable } from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'

const LAB_STATES = new URL('./helpers/lab-states.ts', import.meta.url).href
const SUPERVISOR = new URL('../src/server/runtime/sandbox/container-supervisor.ts', import.meta.url)
  .href

/** A child that registers runs `run-a` / `run-b`, then waits for a signal or exits by itself. */
function childSource(stateDir: string, mode: 'wait' | 'exit'): string {
  return `
import { EventEmitter } from 'node:events'
import { ContainerSupervisor } from ${JSON.stringify(SUPERVISOR)}
import { putUp } from ${JSON.stringify(LAB_STATES)}
const supervisor = new ContainerSupervisor({ stateDir: ${JSON.stringify(stateDir)} })
for (const id of ['run-a', 'run-b']) {
  putUp(supervisor, id, {
    handle: {
      targetId: id + ':app', runId: id, networkName: 'net-' + id, containerName: 'app-' + id,
      containerNames: ['app-' + id], containerIp: '10.0.0.2', imageName: '', origin: 'http://127.0.0.1:1',
      baseUrls: {}, hostPort: 1, internalPort: 8080, healthPath: '/', sanitizedRepoDir: '',
      seededPersonas: [], startedAt: Date.now(), stop: async () => undefined,
    },
    labConfig: {}, primaryService: { name: 'app' }, builtImages: [], containerNames: ['app-' + id],
    containerIds: [], volumes: ['vol-' + id], forwarder: new EventEmitter(),
    proxyContainerName: 'proxy-' + id, proxyDir: '',
  })
}
if (${JSON.stringify(mode)} === 'wait') {
  setInterval(() => {}, 1000)
  console.log('ready')
}
`
}

async function endProcess(t: TestContext, signal: NodeJS.Signals | null) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-exit-hooks-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'argv.log')
  // Echo the last operand, as the engine does for a removed network / volume.
  const shim = `#!/bin/sh\necho "$*" >> '${log}'\n[ "$1" = ps ] && exit 0\nfor a; do :; done\necho "$a"\n`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
  const script = join(dir, 'child.mjs')
  writeFileSync(script, childSource(join(dir, 'state'), signal ? 'wait' : 'exit'))
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, process.execPath, [script], {
    env: { ...process.env, PATH: dir, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  assert.ok(child.stdout && child.stderr)
  let stderr = ''
  child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
  const closed = once(child, 'close') as Promise<[number | null, NodeJS.Signals | null]>
  if (signal) {
    await Promise.race([once(child.stdout, 'data'), closed])
    child.kill(signal)
  } else {
    child.stdout.resume()
  }
  const [code, endedBy] = await closed
  return {
    code,
    endedBy,
    stderr,
    argv: existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : [],
  }
}

describe('sandbox exit hooks', () => {
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP', null] as const) {
    test(`${signal ?? 'exit'} reaps every active run once in one kill-then-remove batch`, async t => {
      const ended = await endProcess(t, signal)
      assert.equal(ended.endedBy, signal, ended.stderr)
      assert.equal(ended.code, signal ? null : 0, ended.stderr)
      const all = 'proxy-run-a app-run-a proxy-run-b app-run-b'
      assert.deepEqual(ended.argv, [
        'ps -aq --filter label=dev.kovo.run=run-a',
        'ps -aq --filter label=dev.kovo.run=run-b',
        `container stop --time 0 ${all}`,
        `container rm --force --volumes ${all}`,
        'network rm net-run-a',
        'volume rm --force vol-run-a',
        'network rm net-run-b',
        'volume rm --force vol-run-b',
      ])
    })
  }

  test('a sibling shutdown listener keeps the signal; dispose unbinds everything', () => {
    const target = new EventEmitter()
    const seen: string[] = []
    const bind = () =>
      bindLabSignalHooks({ target, reap: () => seen.push('reap'), reraise: s => seen.push(s) })
    bind()
    target.once('SIGTERM', () => seen.push('sibling'))
    target.on('SIGHUP', () => seen.push('sibling'))
    target.emit('SIGHUP')
    assert.deepEqual(seen.splice(0), ['reap', 'sibling'])
    target.removeAllListeners()
    bind().dispose()
    assert.deepEqual(target.eventNames(), [])
  })

  test('removal drains every target in argv-bounded batches', () => {
    const names = Array.from({ length: LAB_DOCKER_ARGV_BATCH_SIZE + 1 }, (_, i) => `c${i}`)
    const calls: string[][] = []
    removeContainersSync([...names, 'c0'], argv => {
      calls.push(argv)
      return ''
    })
    assert.deepEqual(
      calls.map(c => c[1]),
      ['stop', 'rm', 'stop', 'rm'],
    )
    const removed = calls.filter(c => c[1] === 'rm').flatMap(c => c.slice(4))
    assert.deepEqual(removed, names)
  })
})

test('owner reap verdict: dead yes, live never, foreign namespace only past the TTL', () => {
  const probes = {
    currentPidNs: 'pid:[1]',
    isPidAlive: (pid: number) => pid === 7,
    readPidStartTime: () => '50',
    foreignOwnerTtlMs: 1_000,
  }
  const reapable = (pid: number, pidNs: string | null, ageMs: number | null) =>
    isOwnerReapable({ pid, pidNs, startTime: '50', ageMs }, probes)
  assert.equal(reapable(8, 'pid:[1]', 0), true)
  assert.equal(reapable(7, 'pid:[1]', 9_999), false)
  assert.equal(reapable(8, 'pid:[2]', 999), false)
  assert.equal(reapable(8, 'pid:[2]', 1_000), true)
  assert.equal(reapable(8, null, null), false)
  assert.equal(reapable(8, 'pid:[2]', Number.NaN), false)
})

test('openSession creates its container while one shared first-open sweep is still listing', async () => {
  const listing = Promise.withResolvers<string>()
  let lists = 0
  let creates = 0
  const backend = new LinuxWorkerBackend({
    dockerRunner: async args => {
      if (args[1] === 'ls') {
        lists += 1
        return await listing.promise
      }
      if (args[1] === 'create') {
        creates += 1
        throw new Error('stop after create')
      }
      return ''
    },
  })
  const signal = new AbortController().signal
  const open = () => backend.openSession('11111111-1111-4111-8111-111111111111', signal)
  await assert.rejects(open())
  await assert.rejects(open())
  assert.deepEqual({ lists, creates }, { lists: 1, creates: 2 })
  listing.resolve('')
  await backend.closeWarmPool()
})
