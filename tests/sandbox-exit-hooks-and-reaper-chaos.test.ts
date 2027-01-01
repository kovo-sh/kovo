/**
 * Worker container reaping under fault ($0, offline; only the engine CLI is a fake).
 *
 *   1. A real process holding an open worker session AND a lab run is ended by each signal: one exit pass removes both,
 *      the worker's container strictly before its host dirs, and the process dies by the signal itself.
 *   2. The first `openSession` sweeps in the background: dead owners go; live and foreign-namespace owners stay.
 *   3. A session whose child dies, or whose reply spilled, removes its container before the dirs mounted into it.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter, once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { PassThrough } from 'node:stream'
import { describe, test, type TestContext } from 'node:test'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  currentPidNamespace,
  LinuxWorkerBackend,
  readProcStartTicks,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withEnv } from './helpers/with-env.ts'

const SANDBOX = new URL('../src/server/runtime/sandbox/', import.meta.url).href
const LAB_STATES = new URL('./helpers/lab-states.ts', import.meta.url).href
const FILE_LOCK = new URL('../scripts/lib/file-lock.mts', import.meta.url).href
const SCRATCH = new URL('../src/server/core/scratch/', import.meta.url).href

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-reaper-chaos-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * How the child ends: by the signal alone, through a graceful listener of its own, or by exiting without any signal.
 */
type Ending = 'signal' | 'graceful' | 'exit'

/** A child holding one open worker session and one registered lab run. */
function childSource(dir: string, ending: Ending): string {
  return `
import { EventEmitter } from 'node:events'
import { writeFileSync } from 'node:fs'
import { ContainerSupervisor } from ${JSON.stringify(`${SANDBOX}container-supervisor.ts`)}
import { putUp } from ${JSON.stringify(LAB_STATES)}
import { LinuxWorkerBackend } from ${JSON.stringify(`${SANDBOX}worker-backend.ts`)}
import { liveStagedScratchDirRegistry } from ${JSON.stringify(`${SCRATCH}live-staged-scratch-dirs.ts`)}
const dir = ${JSON.stringify(dir)}
putUp(new ContainerSupervisor({ stateDir: dir + '/state' }), 'run-a', {
  handle: {
    targetId: 'run-a:app', runId: 'run-a', networkName: 'net-a', containerName: 'app-a',
    containerNames: ['app-a'], containerIp: '10.0.0.2', imageName: '', origin: 'http://127.0.0.1:1',
    baseUrls: {}, hostPort: 1, internalPort: 8080, healthPath: '/', sanitizedRepoDir: '',
    seededPersonas: [], startedAt: Date.now(), stop: async () => undefined,
  },
  labConfig: {}, primaryService: { name: 'app' }, builtImages: [], containerNames: ['app-a'],
  containerIds: [], volumes: [], forwarder: new EventEmitter(), proxyContainerName: 'proxy-a', proxyDir: '',
})
const backend = new LinuxWorkerBackend()
await backend.openSession('a1', new AbortController().signal, { reposDir: dir + '/repos' })
writeFileSync(dir + '/mounts', [...liveStagedScratchDirRegistry()].join('\\n') + '\\n')
const ending = ${JSON.stringify(ending)}
if (ending === 'graceful') process.on('SIGHUP', () => process.exit(7))
if (ending === 'exit') process.exit(0)
setInterval(() => {}, 1000)
console.log('ready')
`
}

/**
 * The engine CLI on the child's `PATH` (shell builtins only). It logs every command, and before each `rm` how many of
 * the session's host dirs still exist; an attached session blocks on its stdin like a live container.
 */
const engineShim = (dir: string) => `#!/bin/sh
case "$1 $2" in
  "container start") while read -r _; do :; done; exit 0 ;;
  "container stop") echo "$*" >> '${dir}/argv.log' ;;
  "container rm")
    n=0
    while read -r d; do [ -d "$d" ] && n=$((n+1)); done < '${dir}/mounts'
    echo "$* | mounted=$n" >> '${dir}/argv.log'
    shift 4; echo "$*" ;;
esac
exit 0
`

async function endProcess(t: TestContext, signal: NodeJS.Signals | null, ending: Ending) {
  const dir = tempDir(t)
  mkdirSync(join(dir, 'repos'))
  writeFileSync(join(dir, 'repos', 'a.ts'), 'export const a = 1\n')
  writeFileSync(join(dir, 'docker'), engineShim(dir))
  chmodSync(join(dir, 'docker'), 0o755)
  writeFileSync(join(dir, 'child.mjs'), childSource(dir, ending))
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, process.execPath, [join(dir, 'child.mjs')], {
    env: { PATH: dir, HOME: dir, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  assert.ok(child.stdout && child.stderr)
  let stderr = ''
  child.stderr.on('data', (chunk: Buffer) => (stderr += chunk.toString('utf8')))
  const closed = once(child, 'close') as Promise<[number | null, NodeJS.Signals | null]>
  if (signal) {
    await Promise.race([once(child.stdout, 'data'), closed])
    child.kill(signal)
  } else child.stdout.resume()
  const [code, endedBy] = await closed
  const lines = (file: string) => {
    const path = join(dir, file)
    return existsSync(path) ? readFileSync(path, 'utf8').trim().split('\n') : []
  }
  return { code, endedBy, stderr, argv: lines('argv.log'), mounts: lines('mounts') }
}

describe('one exit pass reaps worker and lab containers', () => {
  const cases = [
    { signal: 'SIGINT', ending: 'signal', code: null, endedBy: 'SIGINT' },
    { signal: 'SIGTERM', ending: 'signal', code: null, endedBy: 'SIGTERM' },
    { signal: 'SIGHUP', ending: 'signal', code: null, endedBy: 'SIGHUP' },
    { signal: 'SIGHUP', ending: 'graceful', code: 7, endedBy: null },
    { signal: null, ending: 'exit', code: 0, endedBy: null },
  ] as const
  for (const c of cases) {
    test(`${c.signal ?? 'no signal'} (${c.ending}): each container once, before its host dirs`, async t => {
      const ended = await endProcess(t, c.signal, c.ending)
      assert.deepEqual([ended.code, ended.endedBy], [c.code, c.endedBy], ended.stderr)
      assert.equal(ended.mounts.length, 2, 'the session mounts /kovo-ipc and a staged /repos')
      const worker = ended.argv.join('\n').match(/kovo-[a-f0-9-]{36}/)?.[0]
      assert.ok(worker, ended.stderr)
      assert.deepEqual(
        ended.argv.toSorted(),
        [
          `container rm --force --volumes ${worker} | mounted=2`,
          'container rm --force --volumes proxy-a app-a | mounted=2',
          `container stop --time 0 ${worker}`,
          'container stop --time 0 proxy-a app-a',
        ].toSorted(),
      )
      assert.ok(
        ended.argv.indexOf(`container stop --time 0 ${worker}`) <
          ended.argv.indexOf(`container rm --force --volumes ${worker} | mounted=2`),
      )
      assert.deepEqual(
        ended.mounts.filter(dir => existsSync(dir)),
        [],
      )
    })
  }
})

type ShellFrame = { id: string; op: string }

/** An attached session child whose `shell_exec` frames go to `onExec`. */
function sessionChild(onExec: (child: FakeChild, frame: ShellFrame) => void): ChildProcess {
  const child: FakeChild = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(),
    stdout: new PassThrough(),
    stderr: new PassThrough(),
    kill: () => true,
  })
  createInterface({ input: child.stdin }).on('line', line => {
    const frame = JSON.parse(line) as ShellFrame
    if (frame.op === 'shell_exec') onExec(child, frame)
  })
  return child as unknown as ChildProcess
}
type FakeChild = EventEmitter & { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough }

test('the first open sweeps in the background and spares live and foreign owners', async t => {
  using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
  // Two real sibling processes: one still running, one already gone.
  await using teardown = new AsyncDisposableStack()
  const spawnOwner = (source: string) =>
    spawnDisposable(teardown, process.execPath, ['-e', source], { stdio: 'pipe' }).child
  const live = spawnOwner('setInterval(() => {}, 1000)')
  const gone = spawnOwner('')
  await once(gone, 'close')
  const ns = currentPidNamespace() ?? ''
  const row = (id: string, pid: number, pidNs: string, start: string | null) =>
    [
      id.repeat(64),
      `kovo-${randomUUID()}`,
      Date.now(),
      '',
      pid,
      'pool',
      pidNs,
      start ?? '',
      'other',
      'exited',
    ].join('\t')
  const rows = [
    row('a', live.pid!, ns, readProcStartTicks(live.pid!)),
    row('b', gone.pid!, ns, null),
    row('c', live.pid!, ns, '1'), // the pid was recycled: another process started at another tick
    row('d', gone.pid!, 'pid:[1]', null),
  ]
  const listing = Promise.withResolvers<string>()
  const swept = Promise.withResolvers<void>()
  const reaps: string[][] = []
  let lists = 0
  const backend = new LinuxWorkerBackend({
    sessionSpawner: () => sessionChild(() => undefined),
    dockerRunner: async args => {
      if (args[1] === 'ls') {
        lists += 1
        return await listing.promise
      }
      if (lists > 0 && args.some(arg => /^[a-d]{64}$/.test(arg))) reaps.push(args)
      if (args[1] === 'rm' && args.includes('b'.repeat(64))) swept.resolve()
      return ''
    },
  })
  t.after(() => backend.close())
  const open = () => backend.openSession('a1', new AbortController().signal)
  const sessions = [await open(), await open()] // both open while the listing still hangs
  assert.equal(lists, 1)
  assert.deepEqual(reaps, [])
  listing.resolve(rows.join('\n'))
  await swept.promise
  const dead = ['b'.repeat(64), 'c'.repeat(64)]
  assert.deepEqual(reaps, [
    ['container', 'stop', '--time', '0', ...dead],
    ['container', 'rm', '--force', '--volumes', ...dead],
  ])
  for (const session of sessions) await session.close()
})

test('macOS: the start time of an owner is read from ps, in the text the owner sweep of our scripts compares', async t => {
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(
    teardown,
    process.execPath,
    ['-e', 'setInterval(() => {}, 1000)'],
    {
      stdio: 'ignore',
    },
  )
  await once(child, 'spawn')
  const src = `
    Object.defineProperty(process, 'platform', { value: 'darwin' })
    const { classifyOwnerLiveness, readProcStartTicks } = await import(${JSON.stringify(`${SANDBOX}worker-backend-owner.ts`)})
    const { pidStartTime } = await import(${JSON.stringify(FILE_LOCK)})
    const start = readProcStartTicks(${child.pid})
    const judge = startTime => classifyOwnerLiveness({ pid: ${child.pid}, startTime }, { currentPidNs: null })
    console.log(JSON.stringify({
      start, script: pidStartTime(${child.pid}), gone: readProcStartTicks(2 ** 30),
      verdicts: [judge(start), judge('1'), judge(null)],
    }))`
  const r = await spawnAsync(t, process.execPath, ['--input-type=module', '-e', src], {
    cwd: tempDir(t),
    env: { ...process.env, LC_ALL: 'de_DE.UTF-8', TZ: 'Asia/Tokyo' },
    signal: t.signal,
  })
  assert.equal(r.status, 0, r.stderr)
  const { start, script, gone, verdicts } = JSON.parse(r.stdout)
  assert.match(start, /^\d+$/)
  assert.ok(Math.abs(Number(start) - Date.now() / 1000) < 3600, `${start} is now, in UTC`)
  // Linux derives the second from the boot time, which the clock's own corrections may move by one.
  assert.ok(Math.abs(Number(start) - Number(script)) <= 1, `${start} and ${script}`)
  assert.deepEqual([gone, verdicts], [null, ['alive', 'dead', 'alive']])
})

describe('session teardown removes the container before its host dirs', () => {
  /** Opens one session; `removal` settles when the engine finishes the container removal, held until `release`. */
  async function openHeld(t: TestContext, onExec: Parameters<typeof sessionChild>[0]) {
    class ProbeBackend extends LinuxWorkerBackend {
      get tracked(): number {
        return this.activeContainers.size
      }
    }
    const removing = Promise.withResolvers<void>()
    const release = Promise.withResolvers<void>()
    let ipcDir = ''
    let removals = 0
    const backend = new ProbeBackend({
      sessionSpawner: () => sessionChild(onExec),
      dockerRunner: async args => {
        if (args[1] === 'create')
          ipcDir = args.join(' ').match(/(?:src|source)=([^, ]*kovo-ipc[^, ]*)/)?.[1] ?? ''
        if (args[1] === 'rm') {
          removals += 1
          removing.resolve()
          await release.promise
        }
        return ''
      },
    })
    t.after(() => backend.close())
    const session = await backend.openSession('a1', new AbortController().signal)
    assert.ok(existsSync(ipcDir), '/kovo-ipc is mounted from a live host dir')
    return {
      session,
      ipcDir,
      exec: () => session.shellExec({ command: 'ls' }, new AbortController().signal),
      /** The container is still being removed: dir and tracking are intact; both go once it is gone. */
      async assertOrdered() {
        await removing.promise
        await new Promise(resolve => setImmediate(resolve))
        assert.deepEqual([existsSync(ipcDir), backend.tracked], [true, 1])
        release.resolve()
        await session.close()
        assert.deepEqual([existsSync(ipcDir), backend.tracked, removals], [false, 0, 1])
      },
    }
  }

  test('a child that died mid-command', async t => {
    using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
    const held = await openHeld(t, child => child.emit('close', 137))
    await assert.rejects(held.exec(), /exited unexpectedly/)
    await held.assertOrdered()
  })

  for (const body of ['valid', 'tampered'] as const) {
    test(`a ${body} spilled reply followed by a broken frame`, async t => {
      using _env = withEnv({ KOVO_WORKER_AUTO_PULL: undefined })
      const held = await openHeld(t, (child, { id }) => {
        const result = {
          exitCode: 0,
          signal: null,
          timedOut: false,
          durationMs: 1,
          totalBytes: 2,
          truncated: false,
          stdout: 'ok',
          stderr: '',
        }
        const spill = Buffer.from(JSON.stringify({ id, ok: true, result }))
        const name = `${randomUUID()}.json`
        writeFileSync(join(held.ipcDir, name), spill)
        const sha256 = createHash('sha256')
          .update(body === 'valid' ? spill : 'other')
          .digest('hex')
        const resultRef = { path: `/kovo-ipc/${name}`, bytes: spill.length, sha256 }
        // One chunk: the frame that ends the session arrives together with the spill pointer.
        child.stdout.write(`${JSON.stringify({ id, ok: true, resultRef })}\nnot json\n`)
      })
      if (body === 'valid') assert.equal((await held.exec()).stdout, 'ok')
      else await assert.rejects(held.exec(), /checksum mismatch/)
      await held.assertOrdered()
    })
  }
})
