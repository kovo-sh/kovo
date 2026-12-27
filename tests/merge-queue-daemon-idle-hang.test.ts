/**
 * Standing consumer idle hang (merge-queue-daemon.mjs --daemon): an awaited child whose stdout a daemonized
 * descendant inherits (an OpenSSH ControlPersist master, a gate's `&` job) never wedges the loop. Before, the
 * consume cycle (`spawnGroup`) settled on `'close'`, which waits for EVERY pipe holder: the daemon slept with zero
 * children, no log line and the queue flock held, and a SIGTERM only stopped it once the holder died. Now cycles
 * settle on the child's own exit (exit-settled-spawn.mts): the next cycle runs while the holders are still alive,
 * and SIGTERM exits as soon as the current cycle ends.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnExitSettled } from '../scripts/lib/exit-settled-spawn.mts'
import {
  type CycleOpts,
  runQueuedDaemon,
  spawnGroup,
} from '../scripts/lib/merge-queue-consumer.mts'
import {
  CONSUMER_CODE_STALE_EXIT,
  mergeTrainCodePaths,
} from '../scripts/lib/merge-train-code-freshness.mts'
import { enqueueBranch, queuePath } from '../scripts/lib/merge-train-queue-store.mts'
import { overlapSpawn } from '../scripts/lib/pre-enqueue-plan-overlap.mts'

/** A consume-cycle child that leaves a detached stdout holder behind (pid appended to argv[2]), prints, exits. */
const CYCLE_CHILD = `
import { spawn } from 'node:child_process'
import { appendFileSync } from 'node:fs'
const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], {
  detached: true,
  stdio: ['ignore', 'inherit', 'ignore'],
})
appendFileSync(process.argv[2], holder.pid + '\\n')
holder.unref()
process.stdout.write('{"cycle":"done"}\\n')
setTimeout(() => {}, 150)
`

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
const pidsIn = (file: string) => readFileSync(file, 'utf8').split('\n').filter(Boolean).map(Number)

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-daemon-idle-hang-'))
  const cycleChild = join(dir, 'cycle-child.mjs')
  const pids = join(dir, 'holders.pids')
  writeFileSync(cycleChild, CYCLE_CHILD)
  writeFileSync(pids, '')
  t.after(() => {
    for (const pid of pidsIn(pids)) if (alive(pid)) process.kill(pid, 'SIGKILL')
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, cycleChild, pids }
}

test('the daemon loop keeps cycling past stdout holders, and SIGTERM exits after the current cycle', async t => {
  const f = fixture(t)
  const state = join(f.dir, 'state')
  const saved = {
    KOVO_STATE_DIR: process.env.KOVO_STATE_DIR,
    KOVO_GATE_STATE_DIR: process.env.KOVO_GATE_STATE_DIR,
  }
  process.env.KOVO_STATE_DIR = state
  process.env.KOVO_GATE_STATE_DIR = state
  t.after(() => {
    for (const [k, v] of Object.entries(saved))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  })
  enqueueBranch({ branch: 'agents/app-a', sha: 'a'.repeat(40) }, { file: queuePath() })

  const lines: string[] = []
  const log = (m: string) => lines.push(m)
  const before = new Set(process.listeners('SIGTERM'))
  let n = 0
  let holderAliveAtSecondCycle = false
  const runCycle = async (o: CycleOpts) => {
    const k = ++n
    log(`CYCLE_START ${k}`)
    if (k === 2) {
      // Cycle 1 settled while its stdout holder still runs: a 'close'-settled cycle could not have.
      holderAliveAtSecondCycle = alive(pidsIn(f.pids)[0]!)
      // Deliver SIGTERM mid-cycle to the daemon's own handler (exactly what node calls on a real SIGTERM).
      const daemonHandler = process.listeners('SIGTERM').find(l => !before.has(l))
      assert.ok(daemonHandler, 'the daemon installed its SIGTERM handler')
      ;(daemonHandler as (sig: NodeJS.Signals) => void)('SIGTERM')
    }
    const r = await spawnGroup(process.execPath, [f.cycleChild, f.pids], {
      cwd: state,
      abort: o.abortSignal,
    })
    log(`CYCLE_END ${k} code=${r.code} out=${r.output.trim()}`)
    return {
      code: 0,
      dequeued: 1,
      merged: [],
      results: [],
      gateCalls: 0,
      landings: 0,
      queue: { dequeued: 1, settled: { failed: [] } },
    }
  }
  const code = await runQueuedDaemon(
    {
      repo: state,
      base: 'main',
      remoteGate: 'local',
      push: false,
      json: false,
      interval: 0.05,
      coalesceMs: 0,
    },
    {
      lockPath: join(state, 'merge-queue.lock'),
      redLock: join(state, 'main-red.lock'),
      standingFile: join(state, 'standing.json'),
      log,
      codeFreshness: { check: () => ({ stale: false }) },
      settleOwedReopen: () => true,
      onRedLock: async () => false,
      onRedFixForward: async () => ({ kind: 'none', reason: 'no_lock' }) as const,
      runCycle: runCycle as never,
    },
  )
  const out = lines.join('\n')
  assert.equal(code, 0, out)
  assert.equal(holderAliveAtSecondCycle, true, out)
  for (const pid of pidsIn(f.pids))
    assert.ok(alive(pid), `holder ${pid} still alive when the daemon returned`)
  assert.deepEqual(
    lines.filter(l => l.startsWith('CYCLE_')),
    [
      'CYCLE_START 1',
      'CYCLE_END 1 code=0 out={"cycle":"done"}',
      'CYCLE_START 2',
      'CYCLE_END 2 code=0 out={"cycle":"done"}',
    ],
    `the SIGTERM cycle finished and no cycle started after it:\n${out}`,
  )
  assert.ok(
    lines.some(l => l.startsWith('SIGTERM — finishing the current cycle')),
    out,
  )
  assert.equal(lines.at(-1), 'daemon stopped', out)
  assert.ok(
    !process.listeners('SIGTERM').some(l => !before.has(l)),
    'the daemon removed its SIGTERM handler',
  )
})

test('spawnExitSettled settles a never-started child as spawn_error', async t => {
  const f = fixture(t)
  const { settled } = spawnExitSettled(join(f.dir, 'missing-binary'), [], {
    cwd: f.dir,
    env: process.env,
    detached: false,
    stderr: 'capture',
  })
  const r = await settled
  assert.equal(r.exit.kind, 'spawn_error')
  assert.equal(r.output, '')
})

test('a relayed check child ends on its own exit with every line read, though a detached descendant holds its stdout', async t => {
  const f = fixture(t)
  const count = 20_000 // far past one pipe buffer: the drain must not cut the tail
  const body = CYCLE_CHILD.replace(
    `'{"cycle":"done"}\\n'`,
    `'x\\n'.repeat(${count}) + 'verdict\\n'`,
  )
  writeFileSync(f.cycleChild, `${body}process.exitCode = 3\n`)
  const lines: string[] = []
  const child = overlapSpawn(f.dir, process.env)([f.cycleChild, f.pids], l => void lines.push(l))
  t.after(() => child.kill())
  assert.deepEqual(await child.done, { kind: 'exited', code: 3 })
  assert.equal(lines.length, count + 1)
  assert.equal(lines.at(-1), 'verdict')
  const [holder = 0] = pidsIn(f.pids)
  assert.ok(alive(holder), 'the descendant still holds the pipe')
})

test('replaced train code restarts the daemon while main is red, and every wake settles an owed re-open', async t => {
  const state = mkdtempSync(join(tmpdir(), 'mq-daemon-red-stale-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const redLock = join(state, 'main-red.lock')
  writeFileSync(redLock, 'source=manual\n')
  const events: string[] = []
  const code = await runQueuedDaemon(
    {
      ...{ repo: state, base: 'main', remoteGate: 'local', push: false, json: false },
      ...{ interval: 0.05, coalesceMs: 0 },
    },
    {
      lockPath: join(state, 'merge-queue.lock'),
      redLock,
      standingFile: join(state, 'standing.json'),
      log: () => {},
      codeFreshness: {
        check: () => (events.length ? { stale: true, old: 'old', new: 'new' } : { stale: false }),
      },
      settleOwedReopen: () => (events.push('settle'), true),
      onRedLock: async () => (events.push('revert'), false),
      onRedFixForward: async () => ({ kind: 'none', reason: 'no_lock' }) as const,
      runCycle: async () => assert.fail('nothing lands under a red lock'),
    },
  )
  assert.equal(code, CONSUMER_CODE_STALE_EXIT)
  assert.deepEqual(events, ['settle', 'revert'])
  const paths = mergeTrainCodePaths()
  for (const f of ['main-red-lock-proof.mts', 'merge-infra-verdict.mts', 'merge-status.mts'])
    assert.ok(paths.includes(`scripts/lib/${f}`), f)
})
