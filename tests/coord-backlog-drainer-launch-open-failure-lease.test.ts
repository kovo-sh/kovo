/**
 * A dispatch that never starts must strand nothing: when opening its stdout log or spawning it throws after the wave
 * was claimed, or its program does not exist (Node reports that later, as an `error` event of a child without a process
 * id), the live daemon frees the subsystem locks (no TTL, held by its own live PID) and reopens the claim. A dispatch
 * that did run keeps its claims when its child reports an error.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { startableJobs } from '../scripts/lib/coord-backlog-drainer-claims.mts'
import { startDispatch } from '../scripts/lib/coord-backlog-drainer-launch.mts'
import { readBacklog, type BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { acquireSubsystemLock } from '../scripts/lib/subsystem-bot-lock.mts'
import { approveWave, emptyLedger, launchableJobs, registerWave } from '../scripts/wave-ledger.mts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const STAMP = '2026-12-15T00:00:00.000Z'
const timeout = 25_000 // Hang guard, never a speed budget.
const row: BacklogItem = {
  id: 'item-a',
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: ['notes/item-a.md'],
  status: 'open',
  createdAt: STAMP,
  updatedAt: STAMP,
}

/** Fault injection at the process edge: only the dispatcher's own spawn throws synchronously. */
const SPAWN_FAULT = `
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
const real = cp.spawn
cp.spawn = (program, args, ...rest) => {
  if (Array.isArray(args) && args.some(a => String(a).endsWith('/kovo-dispatch.mjs')))
    throw Object.assign(new Error('spawn E2BIG'), { code: 'E2BIG' })
  return real(program, args, ...rest)
}
syncBuiltinESMExports()
`

/**
 * The first dispatch names a program that does not exist (Node's own ENOENT). The second one runs, its child reports an
 * error like that of a failed kill, and it exits 2: without that error, the exit code that hands claims back.
 */
const MISSING_THEN_FAILING = `
import cp from 'node:child_process'
import { syncBuiltinESMExports } from 'node:module'
const real = cp.spawn
let dispatches = 0
cp.spawn = (program, args, ...rest) => {
  if (!Array.isArray(args) || !args.some(a => String(a).endsWith('/kovo-dispatch.mjs')))
    return real(program, args, ...rest)
  if (++dispatches === 1) return real('/nonexistent/kovo-node', args, ...rest)
  const child = real(process.execPath, ['-e', 'setTimeout(() => process.exit(2), 300)'], ...rest)
  setTimeout(() => child.emit('error', new Error('kill EPERM')), 50)
  return child
}
syncBuiltinESMExports()
`
const preloaded = (dir: string, source: string) => {
  const preload = join(dir, 'spawn-fault.mjs')
  writeFileSync(preload, source)
  return { NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` }
}

const faults = [
  {
    name: 'openSync of the dispatch stdout log',
    error: /EISDIR/,
    // A directory squatting on the log path makes the real openSync throw.
    arm: (dir: string) => {
      mkdirSync(join(dir, 'coord-backlog-drainer', row.id, 'dispatch.stdout.log'), {
        recursive: true,
      })
      return {}
    },
  },
  {
    name: 'synchronous spawn of the dispatcher',
    error: /spawn E2BIG/,
    arm: (dir: string) => preloaded(dir, SPAWN_FAULT),
  },
]

/** The real drainer daemon over a one-item backlog in its own state dir; `arm` prepares the fault and returns its env. */
function startDaemon(t: TestContext, arm: (dir: string) => NodeJS.ProcessEnv) {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-launch-fail-'))
  scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const GB_KB = 1024 * 1024
  const probe = `0.1 0.1 64 ${256 * GB_KB} ${240 * GB_KB} 1 1`
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "${probe}"\n`, { mode: 0o700 })
  const lockDir = join(dir, 'subsystem-locks')
  const backlog = join(dir, 'coord-backlog.jsonl')
  writeFileSync(backlog, `${JSON.stringify(row)}\n`)
  const { child } = spawnDisposable(
    scope,
    process.execPath,
    [join(ROOT, 'scripts/coord-backlog-drainer.mts'), '--daemon', '--interval', '600', '--json'],
    {
      env: {
        ...suiteStateEnv(dir),
        ...compileCacheEnv(),
        PATH: `${bin}:${process.env.PATH}`,
        HOME: dir,
        TMPDIR: dir,
        KOVO_TMPDIR: dir,
        KOVO_SUBSYSTEM_LOCK_DIR: lockDir,
        KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
        KOVO_WORKTREES_DIR: join(dir, 'worktrees'),
        KOVO_WARM_FARM_AUTO_PAUSE: '0',
        KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'drainer-fixture' }]),
        ...arm(dir),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let out = ''
  let err = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (err += chunk))
  /** The daemon's output once it holds one of `marks`. */
  const says = async (...marks: readonly string[]) => {
    while (!marks.some(mark => out.includes(mark))) {
      assert.ok(!t.signal.aborted && child.exitCode === null, `no ${marks[0]}\n${out}\n${err}`)
      await sleep(20)
    }
    return out
  }
  /** The daemon is still alive, so only an explicit release can free its locks. */
  const assertLocksFree = () => {
    assert.equal(child.exitCode, null)
    const other = acquireSubsystemLock({
      owner: 'pmr-p0',
      botKind: 'pmr-p0',
      files: row.files,
      ticketId: 'pmr-fix',
      pid: process.pid,
      ttlMs: null,
      lockDir,
    })
    assert.ok(other.ok, `subsystem lock leaked: ${JSON.stringify(other)}`)
    other.release()
  }
  return { child, says, out: () => out, claim: () => readBacklog(backlog)[0], assertLocksFree }
}

describe('real drainer daemon', { concurrency: 2 }, () => {
  for (const { name, error, arm } of faults)
    test(`${name} throws: locks freed, claim reopened`, { timeout }, async t => {
      const daemon = startDaemon(t, arm)
      const out = await daemon.says('"status":"error"')
      assert.match(out, error)
      assert.doesNotMatch(out, /"status":"dispatched"/)
      daemon.assertLocksFree()
      assert.equal(daemon.claim()?.status, 'open', 'claim stranded')
    })

  test('a missing program gives everything back, one that ran does not', { timeout }, async t => {
    const daemon = startDaemon(t, dir => preloaded(dir, MISSING_THEN_FAILING))
    assert.match(await daemon.says('"status":"error"', '"status":"dispatch-failed"'), /ENOENT/)
    assert.doesNotMatch(daemon.out(), /"status":"dispatch(ed|-failed)"/)
    daemon.assertLocksFree()
    assert.equal(daemon.claim()?.status, 'open', 'claim stranded')

    // The next tick claims and dispatches the same item.
    daemon.child.kill('SIGUSR1')
    await daemon.says('"status":"dispatch-failed"')
    assert.match(daemon.out(), /"status":"dispatched","ids":\["item-a"\]/)
    const failed = daemon
      .out()
      .split('\n')
      .find(l => l.includes('"status":"dispatch-failed"'))
    const { released, retained, message } = JSON.parse(failed ?? '')
    assert.deepEqual([released, retained], [[], [row.id]])
    assert.match(message, /kill EPERM/)
    assert.equal(daemon.claim()?.status, 'claimed')
    daemon.assertLocksFree()
  })
})

describe('startDispatch', () => {
  /** A claimed row and a started wave stream, with a count of how often the locks were freed. */
  function claimed(t: TestContext, command: readonly string[]) {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-start-dispatch-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const backlog = join(dir, 'backlog.jsonl')
    const claimedBy = 'coord-backlog-drainer'
    const item = { ...row, status: 'claimed', claimedBy }
    writeFileSync(backlog, `${JSON.stringify(item)}\n`)
    const brief = join(dir, 'brief.md')
    writeFileSync(brief, 'Check the fixture contracts.\n')
    const job = { brief, lease: ['notes/stream-a.md'], model: 'opus', allowKernel: false }
    const wave = { wave: 'wave-a', room: 'room-a', streams: ['stream-a'] }
    const plan = { deps: [], jobs: { 'stream-a': job } }
    const registered = registerWave(emptyLedger(), wave, STAMP)
    const approved = approveWave(registered, wave.wave, plan, 'operator', STAMP)
    const { ready } = launchableJobs(approved, stream => ({ stream, landed: false }))
    const folder = join(dir, 'coord-backlog-drainer', 'stream-a')
    mkdirSync(folder, { recursive: true })
    writeFileSync(join(folder, 'wave.dag.json'), '{"jobs":[{"stream":"stream-a"}]}')
    let freed = 0
    const start = async () =>
      startDispatch({
        command,
        stdoutPath: join(dir, 'dispatch.stdout.log'),
        cwd: dir,
        env: process.env,
        backlog,
        ids: [row.id, 'stream-a'],
        releaseLocks: () => void freed++,
      })
    const asked = { env: suiteStateEnv(dir), repoDir: ROOT, stateDir: dir, running: new Set('') }
    const state = () => {
      const { jobs, unread } = startableJobs(ready, asked)
      assert.deepEqual(unread, [])
      return { row: readBacklog(backlog)[0]?.status, startable: jobs.map(j => j.stream), freed }
    }
    return { dir, start, state }
  }

  test('a program that does not exist gives back the row, the stream and the locks', async t => {
    const f = claimed(t, ['/nonexistent/kovo-node', 'x'])
    await assert.rejects(f.start(), /ENOENT/)
    assert.deepEqual(f.state(), { row: 'open', startable: ['stream-a'], freed: 1 })
  })

  test('a program that starts keeps them, and its caller sees it end', async t => {
    const program = `setInterval(() => {
      if (!require('node:fs').existsSync('go')) return
      console.log('ran')
      process.exit(3)
    }, 10)`
    const f = claimed(t, [process.execPath, '-e', program, '--', '--stream', 'stream-a'])
    const child = await f.start()
    assert.deepEqual(f.state(), { row: 'claimed', startable: [], freed: 0 })
    writeFileSync(join(f.dir, 'go'), '')
    const code = await new Promise(done => child.once('close', done))
    assert.equal(code, 3)
    assert.equal(readFileSync(join(f.dir, 'dispatch.stdout.log'), 'utf8'), 'ran\n')
    // The stream is free once nothing works on it and its log does not say how it ended.
    assert.deepEqual(f.state(), { row: 'claimed', startable: ['stream-a'], freed: 0 })
  })
})
