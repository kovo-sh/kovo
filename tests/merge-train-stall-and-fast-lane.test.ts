/**
 * Merge-train stall reporting (`--status` `stall` / TRAIN_STALL) and the operator `--fast-lane` mode.
 * Unit cases inject the clock, lock, merge-batch runner and proc reader; real-process cases spawn the actual daemon
 * against a temp repo + temp state dir (a concurrent `--once` hits LOCK_BUSY while the fast lane holds the flock).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { setTimeout as delay } from 'node:timers/promises'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  classifyHolder,
  CRITICAL_WAIT_THRESHOLD_MS,
  DEAD_CLAIM_SILENT_THRESHOLD_MS,
  evaluateTrainStall,
  LONG_LOCK_BATCH_THRESHOLD,
  LONG_LOCK_THRESHOLD_MS,
  mergeLockDir,
  NO_LANDING_THRESHOLD_MS,
  runFastLane,
  trainStallLine,
  type FastLaneDeps,
  type FastLaneRecord,
  type StallEntry,
  type StallInput,
} from '../scripts/lib/merge-train-stall.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DAEMON = join(REPO_ROOT, 'scripts/merge-queue-daemon.mjs')
const NOW = Date.parse('2026-12-10T12:00:00Z')
const LOCK_WAIT_MS = 3_600_000 // the harness's gate budget (production: MERGE_GATE_HANG_BUDGETS.remoteGateWallMs)
const iso = (agoMs: number) => new Date(NOW - agoMs).toISOString()
const LIVE = 4242
type AcquireQueueLock = (path: string, waitSeconds: number) => { release(): void } | null
const { acquireQueueLock } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/merge-train-queue.mjs')).href
)) as { acquireQueueLock: AcquireQueueLock }
const CONSUMER_ARGV = ['node', '/r/scripts/lib/merge-train-queue.mjs', 'consume', '--base', 'main']

function stall(entries: StallEntry[], over: Partial<StallInput> = {}) {
  return evaluateTrainStall({
    nowMs: NOW,
    entries,
    mergeLock: null,
    holderArgv: null,
    pidAlive: pid => pid === LIVE,
    held: new Set(),
    ...over,
  })
}
const landed = (agoMs: number): StallEntry => ({
  branch: 'agents/l',
  state: 'landed',
  updatedAt: iso(agoMs),
})
const queued = (agoMs: number, priority = 'normal'): StallEntry => ({
  branch: `agents/q-${agoMs}-${priority}`,
  state: 'queued',
  priority,
  enqueuedAt: iso(agoMs),
})
const inFlight = (i: number, claimedBy: number, claimedAgoMs = 0): StallEntry => ({
  branch: `agents/f${i}`,
  state: 'in_flight',
  claimedBy,
  claimedAt: iso(claimedAgoMs),
})

describe('evaluateTrainStall', () => {
  test('no_landing fires past the threshold and clears at it', () => {
    const over = NO_LANDING_THRESHOLD_MS + 1
    assert.deepEqual(stall([landed(over), queued(over)]).reasons, ['no_landing'])
    assert.deepEqual(stall([landed(NO_LANDING_THRESHOLD_MS), queued(over)]).reasons, [])
    assert.deepEqual(stall([landed(over), queued(NO_LANDING_THRESHOLD_MS)]).reasons, [])
    assert.deepEqual(stall([landed(over)]).reasons, [], 'no ready tickets -> no stall')
    assert.equal(stall([landed(over), queued(over)]).lastLandingAgoMs, over)
  })

  test('long_lock fires for a consumer holding a big batch past the threshold', () => {
    const batch = Array.from({ length: LONG_LOCK_BATCH_THRESHOLD + 1 }, (_, i) => inFlight(i, LIVE))
    const lock = (heldMs: number) => ({ pid: LIVE, host: null, atMs: NOW - heldMs })
    const fired = stall(batch, {
      mergeLock: lock(LONG_LOCK_THRESHOLD_MS + 1),
      holderArgv: CONSUMER_ARGV,
    })
    assert.deepEqual(fired.reasons, ['long_lock'])
    assert.equal(fired.inFlightBatchSize, LONG_LOCK_BATCH_THRESHOLD + 1)
    assert.equal(fired.lockHolder?.branches.length, LONG_LOCK_BATCH_THRESHOLD + 1)
    assert.match(
      trainStallLine(fired) ?? '',
      /^ {2}TRAIN_STALL reasons=long_lock holder=4242:consumer:\d+s$/,
    )
    const atThreshold = stall(batch, {
      mergeLock: lock(LONG_LOCK_THRESHOLD_MS),
      holderArgv: CONSUMER_ARGV,
    })
    assert.deepEqual(atThreshold.reasons, [])
    assert.equal(trainStallLine(atThreshold), null)
    const small = stall(batch.slice(1), {
      mergeLock: lock(LONG_LOCK_THRESHOLD_MS + 1),
      holderArgv: CONSUMER_ARGV,
    })
    assert.deepEqual(small.reasons, [])
    const notConsumer = stall(batch, {
      mergeLock: lock(LONG_LOCK_THRESHOLD_MS + 1),
      holderArgv: null,
    })
    assert.deepEqual(notConsumer.reasons, [])
  })

  test('critical_waiting fires past the threshold and clears at it', () => {
    const fired = stall([queued(CRITICAL_WAIT_THRESHOLD_MS + 1, 'critical'), landed(0)])
    assert.deepEqual(fired.reasons, ['critical_waiting'])
    assert.equal(fired.oldestCriticalWaitMs, CRITICAL_WAIT_THRESHOLD_MS + 1)
    assert.deepEqual(stall([queued(CRITICAL_WAIT_THRESHOLD_MS, 'critical'), landed(0)]).reasons, [])
    assert.deepEqual(stall([queued(CRITICAL_WAIT_THRESHOLD_MS + 1), landed(0)]).reasons, [])
  })

  test('dead_claims fires for gone claimants; only old ones count as silent', () => {
    const young = stall([inFlight(1, 999_999, DEAD_CLAIM_SILENT_THRESHOLD_MS)])
    assert.deepEqual(young.reasons, ['dead_claims'])
    assert.equal(young.silentCount, 0)
    const old = stall([inFlight(1, 999_999, DEAD_CLAIM_SILENT_THRESHOLD_MS + 1), inFlight(2, LIVE)])
    assert.equal(old.silentCount, 1)
    assert.equal(old.inFlightBatchSize, 1)
    assert.deepEqual(stall([inFlight(1, LIVE)]).reasons, [])
  })

  test('an operator-held queued ticket is not ready: no no_landing / critical_waiting (pmr-37a789868fa0)', () => {
    const over = NO_LANDING_THRESHOLD_MS + CRITICAL_WAIT_THRESHOLD_MS
    const held = queued(over, 'critical')
    assert.deepEqual(stall([landed(over), held]).reasons, ['no_landing', 'critical_waiting'])
    assert.deepEqual(stall([landed(over), held], { held: new Set([held.branch]) }).reasons, [])
    assert.equal(stall([landed(over), held], { held: new Set([held.branch]) }).stalled, false)
  })

  test('a dead claim with an unparsable claim time counts as silent (fail closed)', () => {
    const torn: StallEntry = {
      branch: 'agents/torn',
      state: 'in_flight',
      claimedBy: 999_999,
      claimedAt: 'garbage',
    }
    const s = stall([torn])
    assert.deepEqual(s.deadClaims, [{ branch: 'agents/torn', claimedBy: 999_999, ageMs: null }])
    assert.equal(s.silentCount, 1)
  })

  test('the merge lock dir uses the lock module’s one name (pmr-39c79c04981b)', async () => {
    const { MERGE_LOCK_NAME } = (await import(
      pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-merge-lock.mjs')).href
    )) as { MERGE_LOCK_NAME: string }
    assert.equal(basename(mergeLockDir(REPO_ROOT)), MERGE_LOCK_NAME)
    const src = readFileSync(join(REPO_ROOT, 'scripts/lib/merge-train-stall.mts'), 'utf8')
    assert.doesNotMatch(src, /'kovo-dispatch-merge\.lock'/)
  })

  test('holder classification: consumer, merge-batch, unreadable pid', () => {
    assert.equal(classifyHolder(CONSUMER_ARGV), 'consumer')
    assert.equal(
      classifyHolder(['node', '/r/scripts/merge-queue-daemon.mjs', '--drain']),
      'consumer',
    )
    assert.equal(
      classifyHolder(['node', '/r/scripts/merge-batch.mjs', 'agents/x', '--json']),
      'merge-batch',
    )
    assert.equal(
      classifyHolder(['node', '/r/scripts/lib/merge-train-queue.mjs', 'enqueue']),
      'other',
    )
    assert.equal(classifyHolder(null), 'other')
    const s = stall([], { mergeLock: { pid: 77, host: 'h', atMs: null }, holderArgv: null })
    assert.deepEqual(s.lockHolder, { pid: 77, kind: 'other', branches: [], heldMs: null })
  })
})

interface Harness {
  deps: FastLaneDeps
  logs: string[]
  persisted: FastLaneRecord[]
  ran: string[]
  released: () => number
  waits: () => readonly (number | null)[]
  ended: () => number
}

function harness(
  over: Partial<FastLaneDeps> = {},
  opts: { onBase?: string[]; redAfter?: string } = {},
): Harness {
  let clock = NOW
  let releases = 0
  let red = false
  const logs: string[] = []
  const persisted: FastLaneRecord[] = []
  const ran: string[] = []
  const waits: (number | null)[] = []
  let ended = 0
  const deps: FastLaneDeps = {
    acquireLock: () => ({ release: () => void (releases += 1) }),
    lockOwnerPid: () => 31337,
    lockWaitMs: LOCK_WAIT_MS,
    announceWait: w => void waits.push(w.holderPid),
    endWait: () => void (ended += 1),
    redLocked: () => red,
    onBase: b => (opts.onBase?.includes(b) ? 'c'.repeat(40) : null),
    branchHead: () => 'a'.repeat(40),
    settleTicket: () => ({ kind: 'none' }),
    runMergeBatch: b => {
      ran.push(b)
      clock += 2000
      if (b === opts.redAfter) red = true
      return { status: b === opts.redAfter ? 'BLOCKED_RED_MAIN' : 'MERGED', sha: 'd'.repeat(40) }
    },
    now: () => clock,
    sleep: async wait => void (clock += wait),
    log: l => logs.push(l),
    persist: r => persisted.push(structuredClone(r)),
    ...over,
  }
  return {
    deps,
    logs,
    persisted,
    ran,
    released: () => releases,
    waits: () => waits,
    ended: () => ended,
  }
}

describe('runFastLane', () => {
  test('lands branches in order and skips ones already on base', async () => {
    const h = harness({}, { onBase: ['agents/b'] })
    assert.equal(await runFastLane(['agents/a', 'agents/b', 'agents/c'], h.deps), 0)
    assert.deepEqual(h.ran, ['agents/a', 'agents/c'])
    assert.deepEqual(
      h.logs.filter(l => l.startsWith('FAST_LANE ')).map(l => l.split(' ').slice(1, 3).join(' ')),
      [
        'branch=agents/a status=MERGED',
        'branch=agents/b status=ALREADY_ON_BASE',
        'branch=agents/c status=MERGED',
      ],
    )
    assert.match(h.logs[0] ?? '', /^FAST_LANE branch=agents\/a status=MERGED sha=d{40} secs=2$/)
    assert.equal(h.released(), 1)
    assert.equal(h.persisted.length, 1)
    assert.equal(h.persisted[0]?.status, 'FAST_LANE_DONE')
    assert.equal(h.persisted[0]?.heldMs, 4000)
  })

  test('stops at the first main-red.lock', async () => {
    const h = harness({}, { redAfter: 'agents/a' })
    assert.equal(await runFastLane(['agents/a', 'agents/b'], h.deps), 1)
    assert.deepEqual(h.ran, ['agents/a'])
    assert.ok(h.logs.includes('FAST_LANE branch=agents/b status=BLOCKED_RED_LOCK sha=- secs=0'))
    assert.equal(h.persisted[0]?.status, 'FAST_LANE_STOPPED')
    assert.equal(h.released(), 1)
  })

  test('releases the flock after merge-batch throws', async () => {
    const h = harness({
      runMergeBatch: () => {
        throw new Error('boom')
      },
    })
    await assert.rejects(runFastLane(['agents/a'], h.deps), /boom/)
    assert.equal(h.released(), 1)
    assert.equal(h.persisted[0]?.status, 'FAST_LANE_FAIL')
    assert.equal(h.persisted[0]?.error, 'boom')
  })

  test('busy flock past the gate budget -> FAST_LANE_FAIL lock_busy, exit 1, wait withdrawn', async () => {
    const h = harness({ acquireLock: () => null })
    assert.equal(await runFastLane(['agents/a'], h.deps), 1)
    assert.deepEqual(
      h.logs.filter(l => l.startsWith('FAST_LANE_WAIT')),
      [`FAST_LANE_WAIT holder=31337 budget_ms=${LOCK_WAIT_MS}`],
      'one wait line per holder, not one per poll',
    )
    assert.match(h.logs.at(-1) ?? '', /^FAST_LANE_FAIL lock_busy waited_ms=\d+$/)
    assert.deepEqual(h.ran, [])
    assert.equal(h.persisted[0]?.status, 'FAST_LANE_FAIL')
    assert.equal(h.persisted[0]?.error, 'lock_busy')
    assert.ok(h.deps.now() - NOW >= LOCK_WAIT_MS, 'waits out the whole gate budget, not 60s')
    assert.deepEqual([h.waits(), h.ended()], [[31337], 1])
  })

  test('lock busy, then freed by the running batch -> lands next, no lock_busy', async () => {
    let tries = 0
    let holder = 111
    const h = harness({
      acquireLock: () => (++tries < 40 ? null : { release() {} }),
      lockOwnerPid: () => (tries < 20 ? holder : (holder = 222)),
    })
    assert.equal(await runFastLane(['agents/a'], h.deps), 0)
    assert.deepEqual(h.ran, ['agents/a'])
    assert.ok(h.deps.now() - NOW > 60_000, 'waited past the old 60s give-up')
    assert.ok(!h.logs.some(l => l.includes('lock_busy')))
    assert.deepEqual(h.waits(), [111, 222], 'the marker follows a holder change')
    assert.equal(h.ended(), 1, 'the wait marker is withdrawn once the flock is taken')
    assert.equal(h.persisted.at(-1)?.status, 'FAST_LANE_DONE')
  })
})

describe('runFastLane queue tickets', () => {
  test('settles matching tickets, skips other heads, leaves failures', async () => {
    const H = 'a'.repeat(40)
    const tickets = new Map<string, { sha: string; state: string; landed?: string }>([
      ['agents/ok', { sha: H, state: 'in_flight' }],
      ['agents/moved', { sha: 'f'.repeat(40), state: 'queued' }],
      ['agents/base', { sha: 'c'.repeat(40), state: 'queued' }],
      ['agents/bad', { sha: H, state: 'queued' }],
    ])
    const h = harness(
      {
        runMergeBatch: b => ({
          status: b === 'agents/bad' ? 'CONFLICT' : 'MERGED',
          sha: 'd'.repeat(40),
        }),
        settleTicket: (b, head, landedSha) => {
          const t = tickets.get(b)
          if (!t || t.state === 'landed') return { kind: 'none' }
          if (t.sha !== head) return { kind: 'other_head', ticket: t.sha }
          Object.assign(t, { state: 'landed', landed: landedSha })
          return { kind: 'landed', ticket: t.sha }
        },
      },
      { onBase: ['agents/base'] },
    )
    const order = ['agents/ok', 'agents/moved', 'agents/base', 'agents/bad']
    assert.equal(await runFastLane(order, h.deps), 1)
    assert.deepEqual(tickets.get('agents/ok'), { sha: H, state: 'landed', landed: 'd'.repeat(40) })
    assert.equal(tickets.get('agents/moved')?.state, 'queued')
    assert.ok(
      h.logs.includes(
        `FAST_LANE_TICKET_SKIPPED branch=agents/moved ticket=${'f'.repeat(40)} landed=${H}`,
      ),
    )
    assert.equal(tickets.get('agents/base')?.state, 'landed')
    assert.deepEqual(tickets.get('agents/bad'), { sha: H, state: 'queued' })
  })
})

describe('fast-lane ticket settle CAS', () => {
  test('a refused markLanded is logged SETTLE_SKIPPED, never TICKET_LANDED (pmr-2533eea24659)', async () => {
    const h = harness({
      runMergeBatch: () => ({ status: 'MERGED', sha: 'd'.repeat(40) }),
      settleTicket: () => ({ kind: 'settle_skipped', ticket: 'a'.repeat(40) }),
    })
    assert.equal(await runFastLane(['agents/dropped'], h.deps), 0)
    assert.ok(
      h.logs.includes(
        `FAST_LANE_TICKET_SETTLE_SKIPPED branch=agents/dropped ticket=${'a'.repeat(40)} landed=${'d'.repeat(40)}`,
      ),
      h.logs.join('\n'),
    )
    assert.equal(h.logs.filter(l => l.startsWith('FAST_LANE_TICKET_LANDED')).length, 0)
  })
})

describe('real process', () => {
  function fixture(t: { after: (fn: () => void) => void }) {
    const root = mkdtempSync(join(tmpdir(), 'mq-fast-lane-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const repo = join(root, 'repo')
    const origin = join(root, 'origin.git')
    const state = join(root, 'state')
    mkdirSync(state)
    const g = (cwd: string, ...args: string[]) => {
      const r = spawnSync(
        'git',
        ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', ...args],
        {
          encoding: 'utf8',
        },
      )
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    g(root, 'init', '-q', '--bare', '-b', 'main', origin)
    g(root, 'init', '-q', '-b', 'main', repo)
    g(repo, 'commit', '-q', '--allow-empty', '-m', 'base')
    g(repo, 'branch', 'agents/landed')
    g(repo, 'remote', 'add', 'origin', origin)
    g(repo, 'push', '-q', 'origin', 'main')
    g(repo, 'checkout', '-q', '-b', 'agents/pending')
    g(repo, 'commit', '-q', '--allow-empty', '-m', 'pending')
    g(repo, 'checkout', '-q', 'main')
    const env = { ...process.env, KOVO_GATE_STATE_DIR: state, KOVO_STATE_DIR: state }
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [DAEMON, ...args, '--repo', repo], {
        encoding: 'utf8',
        env,
        timeout: 20_000,
      })
    return { repo, state, run, head: (ref: string) => g(repo, 'rev-parse', ref) }
  }

  test('fast lane skips a landed branch, stops at the red lock, and --status shows the pass', t => {
    const f = fixture(t)
    const skip = f.run('--fast-lane', 'agents/landed')
    assert.equal(skip.status, 0, skip.stderr)
    assert.match(
      skip.stderr,
      new RegExp(
        `FAST_LANE branch=agents/landed status=ALREADY_ON_BASE sha=${f.head('agents/landed')}`,
      ),
    )
    writeFileSync(join(f.state, 'main-red.lock'), 'reason=test\n')
    const red = f.run('--fast-lane', 'agents/pending,agents/landed')
    assert.equal(red.status, 1, red.stderr)
    assert.match(red.stderr, /FAST_LANE branch=agents\/pending status=BLOCKED_RED_LOCK/)
    assert.doesNotMatch(red.stderr, /branch=agents\/landed/)
    const s = f.run('--status', '--json')
    assert.equal(s.status, 0, s.stderr)
    const status = JSON.parse(s.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.equal(status.last_pass.status, 'FAST_LANE_STOPPED')
    assert.deepEqual(status.last_pass.fast_lane.branches, ['agents/pending', 'agents/landed'])
    assert.equal(status.stall.stalled, false)
    assert.equal(status.stall.lockHolder, null)
  })

  test('--status reports a dead-claim stall and counts it as silent', t => {
    const f = fixture(t)
    const queue = {
      schema: 'kovo.merge-train-queue/v1',
      entries: [
        {
          branch: 'agents/pending',
          sha: f.head('agents/pending'),
          state: 'in_flight',
          status: null,
          claimedBy: 2 ** 30,
          claimedAt: new Date(Date.now() - DEAD_CLAIM_SILENT_THRESHOLD_MS - 60_000).toISOString(),
          updatedAt: new Date().toISOString(),
        },
      ],
    }
    writeFileSync(join(f.state, 'merge-train-queue.json'), JSON.stringify(queue))
    const s = f.run('--status', '--json')
    assert.equal(s.status, 0, s.stderr)
    const status = JSON.parse(s.stdout.trim().split('\n').at(-1) ?? '{}')
    assert.deepEqual(status.stall.reasons, ['dead_claims'])
    assert.ok(status.silentFailureCount >= 1)
    const text = f.run('--status')
    assert.match(text.stdout, /^ {2}TRAIN_STALL reasons=dead_claims holder=none$/m)
  })

  test('fast lane waits out a busy flock: consumers yield, --status shows it, it lands next', async t => {
    const f = fixture(t)
    const lockPath = join(f.state, 'merge-queue.lock')
    const batch = acquireQueueLock(lockPath, 0) // the running batch holds the consumer flock
    assert.ok(batch)
    const fast = spawnAsync(
      t,
      process.execPath,
      [DAEMON, '--fast-lane', 'agents/landed', '--repo', f.repo],
      {
        cwd: f.repo,
        env: { ...process.env, KOVO_GATE_STATE_DIR: f.state, KOVO_STATE_DIR: f.state },
        timeout: 20_000,
      },
    )
    const marker = join(f.state, 'fast-lane-wait.json')
    for (let i = 0; i < 100 && !existsSync(marker); i++) await delay(50)
    assert.ok(existsSync(marker), 'wait marker published')
    const status = f.run('--status')
    assert.match(
      status.stdout,
      /^ {2}FAST_LANE_WAITING pid=\d+ since=\S+ holder=\d+ branches=agents\/landed$/m,
    )
    const drain = f.run('--drain')
    assert.match(drain.stdout, /merge-train: YIELD_FAST_LANE cycles=0/, drain.stderr)
    batch.release() // the batch finishes: the fast lane takes the flock next
    const { status: code, stderr } = await fast
    assert.equal(code, 0, stderr)
    assert.match(stderr, /FAST_LANE_WAIT holder=/)
    assert.match(stderr, /FAST_LANE branch=agents\/landed status=ALREADY_ON_BASE/)
    assert.doesNotMatch(stderr, /lock_busy/)
    assert.ok(!existsSync(marker), 'wait marker withdrawn')
    assert.doesNotMatch(f.run('--status').stdout, /FAST_LANE_WAITING/)
  })

  test('fast lane holds the consumer flock so a concurrent --once gets LOCK_BUSY', async t => {
    const f = fixture(t)
    const lockPath = join(f.state, 'merge-queue.lock')
    let concurrent = ''
    const h = harness({
      acquireLock: () => acquireQueueLock(lockPath, 0),
      runMergeBatch: () => {
        concurrent = f.run('--once').stderr
        return { status: 'MERGED', sha: 'e'.repeat(40) }
      },
    })
    assert.equal(await runFastLane(['agents/pending'], h.deps), 0)
    assert.match(concurrent, /LOCK_BUSY/)
    const free = acquireQueueLock(lockPath, 0)
    assert.ok(free, 'flock released after the fast lane')
    free.release()
    assert.equal(readFileSync(lockPath, 'utf8'), '')
  })
})
