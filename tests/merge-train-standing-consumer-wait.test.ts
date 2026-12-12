/**
 * Ticket waiters (merge-train-dag-wait.mts, shared by kovo-dispatch DAG waits and merge-train-land via
 * createDagMergeTrain) never kick a one-shot sweep while a standing `merge-queue-daemon.mjs --daemon` consumer is
 * live (merge-train-standing-consumer.mts); with none they kick with a capped LOCK_BUSY / IDLE backoff and log
 * one fallback line; a red lock still suppresses every kick.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { waitForTicket, type Sweep, type WaitTicket } from '../scripts/lib/merge-train-dag-wait.mts'
import {
  liveStandingConsumer,
  registerStandingConsumer,
  standingConsumerPath,
  type StandingProbe,
} from '../scripts/lib/merge-train-standing-consumer.mts'

const BRANCH = 'agents/standing-target'
const SHA = 'b'.repeat(40)
const POLL_MS = 2000
const CAP_MS = 15_000

function harness(o: {
  driver: (now: number) => string | null
  red?: (now: number) => string | null
  onKick: (n: number, now: number) => Sweep
  landAt: number
}) {
  let landedByKick = false
  let clock = 0
  let kicks = 0
  const sleeps: number[] = []
  const lines: string[] = []
  const ticket = (): WaitTicket => ({
    sha: SHA,
    state: landedByKick || clock >= o.landAt ? 'landed' : 'queued',
    status: landedByKick || clock >= o.landAt ? 'MERGED' : null,
    reason: '',
    logPath: null,
  })
  const run = () =>
    waitForTicket(BRANCH, SHA, {
      readTicket: () => ticket(),
      kick: async () => {
        const sweep = o.onKick(++kicks, clock)
        landedByKick = sweep.status === 'DRAINED'
        return sweep
      },
      redLock: () => (o.red ? o.red(clock) : null),
      sweepDriver: () => o.driver(clock),
      outcome: (_b, status, exit) => ({ status, exit }),
      say: l => lines.push(l),
      checkCode: () => {},
      now: () => clock,
      sleep: async ms => {
        sleeps.push(ms)
        clock += ms
      },
      lockTimeoutMs: 600_000,
      lockPollMs: POLL_MS,
      backoffCapMs: CAP_MS,
    })
  return { run, sleeps, lines, kicks: () => kicks }
}

const fallbackLines = (lines: string[]) =>
  lines.filter(l => l.includes('no live standing consumer'))

describe('waitForTicket sweep ownership', () => {
  test('standing consumer live: zero kicks, ticket re-read every poll until it lands', async () => {
    const h = harness({
      driver: () => 'standing consumer pid=42 since t0',
      onKick: () => assert.fail('kicked while a standing consumer is live'),
      landAt: 10 * POLL_MS,
    })
    assert.deepEqual(await h.run(), { status: 'MERGED', exit: 0 })
    assert.equal(h.kicks(), 0)
    assert.deepEqual(new Set(h.sleeps), new Set([POLL_MS]))
    assert.deepEqual(fallbackLines(h.lines), [])
    assert.equal(h.lines.filter(l => l.includes('sweeps driven by standing consumer')).length, 1)
  })

  test('standing consumer down: kicks with a capped LOCK_BUSY backoff and one fallback line', async () => {
    const h = harness({
      driver: () => null,
      onKick: () => ({ status: 'LOCK_BUSY' }),
      landAt: 60_000,
    })
    assert.deepEqual(await h.run(), { status: 'MERGED', exit: 0 })
    assert.deepEqual(h.sleeps.slice(0, 5), [2000, 4000, 8000, CAP_MS, CAP_MS])
    assert.ok(Math.max(...h.sleeps) <= CAP_MS)
    assert.equal(h.kicks(), h.sleeps.length)
    assert.equal(fallbackLines(h.lines).length, 1)
  })

  test('standing consumer appears mid-wait: kicking stops; it dies: one new fallback line', async () => {
    const kicksAt: number[] = []
    const h = harness({
      driver: now => (now >= 6000 && now < 20_000 ? 'standing consumer pid=7 since t1' : null),
      onKick: (_n, now) => {
        kicksAt.push(now)
        return { status: 'IDLE' }
      },
      landAt: 40_000,
    })
    assert.deepEqual(await h.run(), { status: 'MERGED', exit: 0 })
    assert.deepEqual(
      kicksAt.filter(t => t >= 6000 && t < 20_000),
      [],
    )
    assert.ok(kicksAt.some(t => t < 6000) && kicksAt.some(t => t >= 20_000))
    assert.equal(fallbackLines(h.lines).length, 2)
  })

  test('red lock with no standing consumer: still never kicks', async () => {
    const h = harness({
      driver: () => null,
      red: now => (now < 8000 ? 'reason=ci red' : null),
      onKick: (_n, now) => {
        assert.ok(now >= 8000, 'kicked while main-red.lock present')
        return { status: 'DRAINED' }
      },
      landAt: Infinity,
    })
    assert.deepEqual(await h.run(), { status: 'MERGED', exit: 0 })
    assert.equal(h.kicks(), 1)
  })
})

describe('liveStandingConsumer', () => {
  const daemonArgv = ['node', '/r/scripts/merge-queue-daemon.mjs', '--daemon']
  const probe = (p: Partial<StandingProbe>): StandingProbe => ({
    host: 'h1',
    pidAlive: () => true,
    cmdline: () => daemonArgv,
    ...p,
  })
  const withRecord = (body: string | null, fn: (file: string) => void) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-standing-'))
    try {
      const file = standingConsumerPath(dir)
      if (body !== null) writeFileSync(file, body)
      fn(file)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  const rec = JSON.stringify({ pid: 4242, host: 'h1', at: 't0' })

  test('live only for this host, a live pid, and a pid still running the --daemon consumer', () => {
    withRecord(rec, f => assert.equal(liveStandingConsumer(f, probe({}))?.pid, 4242))
    withRecord(rec, f => assert.equal(liveStandingConsumer(f, probe({ host: 'h2' })), null))
    withRecord(rec, f =>
      assert.equal(liveStandingConsumer(f, probe({ pidAlive: () => false })), null),
    )
    const reused = probe({ cmdline: () => ['node', 'merge-queue-daemon.mjs', '--once'] })
    withRecord(rec, f => assert.equal(liveStandingConsumer(f, reused), null))
    withRecord(rec, f =>
      assert.equal(liveStandingConsumer(f, probe({ cmdline: () => null }))?.pid, 4242),
    )
  })

  test('absent or torn record: no live consumer (waiters fall back to kicking)', () => {
    withRecord(null, f => assert.equal(liveStandingConsumer(f, probe({})), null))
    withRecord('{"pid":', f => assert.equal(liveStandingConsumer(f, probe({})), null))
    withRecord('{"pid":0,"host":"h1"}', f => assert.equal(liveStandingConsumer(f, probe({})), null))
  })

  test('release removes only its own record', () => {
    withRecord(null, f => {
      const release = registerStandingConsumer(f, 111)
      writeFileSync(f, JSON.stringify({ pid: 222, host: 'h1', at: 't' }))
      release()
      assert.ok(existsSync(f), 'a newer consumer record survives an older release')
    })
  })
})

describe('real process', () => {
  const daemonScript = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))

  test(
    'merge-queue-daemon --daemon registers while running (--status reports it) and unregisters on SIGTERM',
    {
      timeout: 4500,
    },
    async t => {
      const repo = mkdtempSync(join(tmpdir(), 'kovo-standing-daemon-'))
      t.after(() => rmSync(repo, { recursive: true, force: true }))
      const env = Object.fromEntries(
        Object.entries(process.env).filter(([key]) => !/^(?:_?KOVO_|GIT_)/.test(key)),
      )
      const git = (...a: string[]) =>
        execFileSync('git', ['-c', 'user.name=f', '-c', 'user.email=f@example.com', ...a], {
          cwd: repo,
          env,
          encoding: 'utf8',
        }).trim()
      git('init', '-q', '-b', 'main')
      git('commit', '-q', '--allow-empty', '-m', 'base')
      const state = join(repo, 'state')
      const daemonEnv = {
        ...env,
        KOVO_GATE_STATE_DIR: state,
        KOVO_STATE_DIR: state,
        KOVO_TMPDIR: join(repo, 'tmp'),
        KOVO_POOL_LEASES_PATH: join(repo, 'pool-leases.json'),
        KOVO_MERGE_COALESCE_MS: '0',
      }
      const file = standingConsumerPath(state)
      const { child: daemon } = spawnDisposable(t, process.execPath, [daemonScript, '--daemon'], {
        cwd: repo,
        env: daemonEnv,
        stdio: ['ignore', 'ignore', 'pipe'],
      })
      const closed = once(daemon, 'close')
      let stderr = ''
      daemon.stderr?.setEncoding('utf8').on('data', c => (stderr += c))
      const deadline = performance.now() + 3000
      while (liveStandingConsumer(file)?.pid !== daemon.pid) {
        assert.ok(performance.now() < deadline, `daemon never registered: ${stderr}`)
        await delay(20)
      }
      const status = JSON.parse(
        execFileSync(process.execPath, [daemonScript, '--status', '--json'], {
          cwd: repo,
          env: daemonEnv,
          encoding: 'utf8',
        }),
      )
      assert.equal(status.standingConsumer?.pid, daemon.pid)
      daemon.kill('SIGTERM')
      await closed
      assert.equal(existsSync(file), false, `record left behind: ${stderr}`)
      assert.equal(liveStandingConsumer(file), null)
    },
  )
})
