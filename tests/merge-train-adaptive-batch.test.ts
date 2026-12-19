/**
 * Adaptive normal-lane batch size + bounded reclaim (scripts/lib/merge-train-batch-size.mts, wired into
 * merge-train-queue.mjs `dequeueReadyBatch` / `applyBatchResults`). A consumer restart over a deep backlog
 * must claim N (8 with no recorded size) oldest tickets, never the whole queue; N doubles after a first-try
 * combined pass and halves (>= 1) after solo fan-out / bisect, clamped to SOLO_ROUNDS_BUDGET x solo slots. Hermetic temp queue files + clock.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  ADAPTIVE_START,
  adaptiveCeiling,
  batchOutcome,
  nextAdaptiveSize,
  queueAdaptiveSize,
} from '../scripts/lib/merge-train-batch-size.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'merge-queue-daemon.mjs')
const q = await import(pathToFileURL(LIB).href)

const NOW = Date.parse('2026-12-10T08:30:00.000Z')
const MIN = 60_000
const iso = (msAgo: number) => new Date(NOW - msAgo).toISOString()
const hex = (i: number) => i.toString(16).padStart(40, '0')
const TIP = hex(0xabc)

type Claim = { branch: string; sha: string; priority?: string }

const ticket = (i: number, priority = 'normal') => ({
  branch: `agents/a-${String(i).padStart(2, '0')}`,
  sha: hex(i + 1),
  stream: `a-${i}`,
  priority,
  state: 'queued',
  attempts: 0,
  enqueuedAt: iso(60 * MIN - i * 1000),
  updatedAt: iso(60 * MIN - i * 1000),
  status: null,
  nonKernel: true,
})
const backlog = (n: number) => Array.from({ length: n }, (_, i) => ticket(i))

function queueFile(t: TestContext, entries: object[], extra: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-adaptive-batch-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const body = { schema: q.QUEUE_SCHEMA, updatedAt: null, entries, ...extra }
  writeFileSync(file, `${JSON.stringify(body)}\n`)
  return file
}

/** Run `fn` with merge-train-queue stderr captured. */
function captured<T>(fn: () => T): { value: T; stderr: string } {
  const lines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
  }
}

/** Claim with an injected solo-slot probe result (16 slots = ceiling 32 unless a test says otherwise). */
const claim = (file: string, soloSlots: number | null = 16) =>
  captured(() => q.dequeueReadyBatch({ file, now: () => NOW, soloSlots }) as Claim[])

/** Settle `claims` as one combined first-try pass (every row MERGED on one tip). */
const settlePass = (file: string, claims: Claim[]) =>
  captured(() =>
    q.applyBatchResults(
      claims,
      claims.map(c => ({ branch: c.branch, status: 'MERGED', sha: TIP })),
      { file, mainSha: TIP },
    ),
  )
/** Settle `claims` as a red combined gate: one member GATE_FAILED, the rest landed via solo fan-out. */
const settleSplit = (file: string, claims: Claim[]) =>
  captured(() =>
    q.applyBatchResults(
      claims,
      claims.map((c, i) =>
        i === 0
          ? { branch: c.branch, status: 'GATE_FAILED', sha: c.sha }
          : { branch: c.branch, status: 'MERGED', sha: hex(0x900 + i) },
      ),
      { file, mainSha: TIP },
    ),
  )
const recorded = (file: string) => JSON.parse(readFileSync(file, 'utf8')).batchSize

describe('adaptive normal-lane merge-train batch size', () => {
  test('72 queued with no history: first claim is 8 oldest, logged with adaptive + passRate + depth', t => {
    const file = queueFile(t, backlog(72))
    const { value, stderr } = claim(file)
    assert.deepEqual(
      value.map(c => c.branch),
      backlog(8).map(e => e.branch),
    )
    assert.match(
      stderr,
      /^merge-train-queue: BATCH_SIZE lane=rest p=none samples=0 n=8 adaptive=8 passRate=none queued=72 ceiling=32 slots=16 band=none$/m,
    )
  })

  test('a first-try combined pass doubles N (next claim 16); a split halves it (next claim 4)', t => {
    const passFile = queueFile(t, backlog(72))
    const first = claim(passFile).value
    assert.match(
      settlePass(passFile, first).stderr,
      /BATCH_ADAPT outcome=passed_first_try adaptive=8->16/,
    )
    assert.equal(recorded(passFile), 16)
    assert.equal(claim(passFile).value.length, 16)

    const failFile = queueFile(t, backlog(72))
    const red = claim(failFile).value
    assert.match(settleSplit(failFile, red).stderr, /BATCH_ADAPT outcome=split adaptive=8->4/)
    assert.equal(recorded(failFile), 4)
    assert.equal(claim(failFile).value.length, 4)
  })

  test('N is clamped to [1, ceiling] and only gate verdicts move it', t => {
    const PASSED = { kind: 'passed_first_try' } as const
    const SPLIT = { kind: 'split', cause: 'gate' } as const
    const NONE = { kind: 'none' } as const
    assert.equal(nextAdaptiveSize(32, PASSED, 32), 32)
    assert.equal(nextAdaptiveSize(20, PASSED, 32), 32)
    assert.equal(nextAdaptiveSize(1, SPLIT, 8), 1)
    assert.equal(nextAdaptiveSize(5, SPLIT, 8), 2)
    assert.equal(nextAdaptiveSize(8, NONE, 8), 8)
    assert.equal(queueAdaptiveSize({}, 32, 'rest'), ADAPTIVE_START)
    assert.equal(queueAdaptiveSize({}, 4, 'rest'), 4)
    assert.throws(() => queueAdaptiveSize({ batchSize: 0 }, 8, 'rest'), /illegal batchSize/)
    assert.throws(() => adaptiveCeiling(0), /illegal soloSlots/)
    assert.deepEqual(batchOutcome([{ status: 'CONFLICT_DEFERRED', sha: hex(1) }]), NONE)
    assert.deepEqual(batchOutcome([{ status: 'MAIN_RED', sha: hex(1) }]), NONE)
    // Landings spread over several tips = rolling solo fan-out groups, not one combined gate.
    assert.deepEqual(
      batchOutcome([
        { status: 'MERGED', sha: hex(1) },
        { status: 'MERGED', sha: hex(2) },
      ]),
      { kind: 'split', cause: 'flake' },
    )

    const ceil = queueFile(t, backlog(72), { batchSize: 32 })
    const big = claim(ceil).value
    assert.equal(big.length, 32)
    settlePass(ceil, big)
    assert.equal(recorded(ceil), 32, 'ceiling 32')

    const floor = queueFile(t, backlog(5), { batchSize: 1 })
    const one = claim(floor).value
    assert.equal(one.length, 1)
    settleSplit(floor, one)
    assert.equal(recorded(floor), 1, 'floor 1')
  })

  test('the ceiling tracks solo fan-out capacity: 2 rounds x eligible solo slots', t => {
    assert.deepEqual(adaptiveCeiling(4), { slots: 4, ceiling: 8 })
    assert.deepEqual(adaptiveCeiling(6), { slots: 6, ceiling: 12 })
    assert.deepEqual(
      adaptiveCeiling(null),
      { slots: 2, ceiling: 4 },
      'probe unavailable: default 2 slots',
    )

    // 4 slots: 8 -> pass -> stays 8 (doubling stops at the ceiling).
    const four = queueFile(t, backlog(72))
    const a = claim(four, 4)
    assert.equal(a.value.length, 8)
    assert.match(
      a.stderr,
      /BATCH_SIZE lane=rest .* n=8 adaptive=8 passRate=none queued=72 ceiling=8 slots=4 band=none$/m,
    )
    assert.match(settlePass(four, a.value).stderr, /adaptive=8->8/)
    assert.equal(recorded(four), 8)

    // 6 slots: 8 -> 12 (ceiling), then stays 12.
    const six = queueFile(t, backlog(72))
    settlePass(six, claim(six, 6).value)
    assert.equal(recorded(six), 12)
    assert.equal(claim(six, 6).value.length, 12)

    // Probe unavailable: ceiling 4.
    const none = queueFile(t, backlog(72))
    const n = claim(none, null)
    assert.equal(n.value.length, 4)
    assert.match(n.stderr, /adaptive=4 passRate=none queued=72 ceiling=4 slots=2 band=none$/m)

    // A recorded 32 with 4 slots claims 8; halving from the clamped size is unchanged (8 -> 4).
    const big = queueFile(t, backlog(72), { batchSize: 32 })
    const b = claim(big, 4)
    assert.equal(b.value.length, 8)
    assert.match(
      b.stderr,
      /BATCH_SIZE lane=rest .* n=8 adaptive=8 .* ceiling=8 slots=4 band=none$/m,
    )
    assert.match(settleSplit(big, b.value).stderr, /outcome=split adaptive=8->4/)
    assert.equal(recorded(big), 4)
  })

  test('72 in-flight tickets of a dead claimant are reclaimed, then only the 8 oldest are claimed', t => {
    const dead = spawnSync(process.execPath, ['-e', '']).pid
    // Array order scrambled: reclaim keeps the original enqueuedAt, so the claim is oldest first.
    const inFlight = backlog(72)
      .reverse()
      .map(e => ({ ...e, state: 'in_flight', claimedBy: dead, attempts: 1, updatedAt: iso(0) }))
    const file = queueFile(t, inFlight)
    const { value, stderr } = claim(file)
    assert.match(
      stderr,
      new RegExp(`^merge-train-queue: RECLAIMED n=72 from_pid=${dead} cause=crash$`, 'm'),
    )
    assert.deepEqual(
      value.map(c => c.branch),
      backlog(8).map(e => e.branch),
    )
    const after = JSON.parse(readFileSync(file, 'utf8')).entries as {
      state: string
      enqueuedAt: string
    }[]
    assert.equal(after.filter(e => e.state === 'queued').length, 64)
    assert.ok(
      after
        .filter(e => e.state === 'queued')
        .every(e => (e as { attempts?: number }).attempts === 0),
      'a reclaimed claim refunds its attempt (never drains the re-queue budget)',
    )
    assert.deepEqual(
      after.map(e => e.enqueuedAt).sort(),
      inFlight.map(e => e.enqueuedAt).sort(),
      'reclaim never rewrites enqueuedAt',
    )
  })

  test('a pass-rate size smaller than N wins', t => {
    const settled = (i: number, status: string) => ({
      ...ticket(100 + i),
      state: status === 'MERGED' ? 'landed' : 'failed',
      status,
      attempts: 1,
      updatedAt: iso(5 * MIN),
    })
    const history = [
      ...Array.from({ length: 9 }, (_, i) => settled(i, 'MERGED')),
      settled(9, 'GATE_FAILED'),
    ]
    const file = queueFile(t, [...history, ...backlog(40)], { batchSize: 16 })
    const { value, stderr } = claim(file)
    assert.equal(value.length, 6, 'p = 0.9 -> 6 < 16')
    assert.match(
      stderr,
      /BATCH_SIZE lane=rest p=0.90 samples=10 n=6 adaptive=16 passRate=6 queued=40 ceiling=32 slots=16 band=none$/m,
    )
  })

  test('an all-critical claim never resizes the normal lane; the normal lane claims next', t => {
    const file = queueFile(t, [ticket(50, 'critical')], { batchSize: 16 })
    const crit = claim(file)
    assert.deepEqual(
      crit.value.map(c => c.branch),
      [ticket(50).branch],
    )
    assert.match(
      crit.stderr,
      /BATCH_SIZE lane=critical p=none samples=0 n=1 adaptive=16 /,
      'critical claims log their lane',
    )
    settleSplit(file, crit.value)
    assert.equal(recorded(file), 16)
    // The backlog arrives after the critical claim (a ready normal would ride it: NORMAL-LANE-STARVE: a).
    const doc = JSON.parse(readFileSync(file, 'utf8'))
    writeFileSync(
      file,
      `${JSON.stringify({ ...doc, entries: [...doc.entries, ...backlog(20)] })}\n`,
    )
    assert.equal(claim(file).value.length, 16, 'alternation: the normal lane claims next')
  })

  test('real process: a second consumer gets LOCK_BUSY while the consumer flock is held', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-adaptive-lock-'))
    t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 50, retryDelay: 100 }))
    const repo = join(root, 'repo')
    const state = join(root, 'state')
    mkdirSync(repo)
    mkdirSync(state)
    const inherited = Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k))
    const env = {
      ...Object.fromEntries(inherited),
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
      KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
      KOVO_MERGE_COALESCE_MS: '0',
    }
    assert.equal(spawnSync('git', ['init', '-q', '-b', 'main'], { cwd: repo, env }).status, 0)
    const file = join(state, 'merge-train-queue.json')
    writeFileSync(
      file,
      `${JSON.stringify({ schema: q.QUEUE_SCHEMA, updatedAt: null, entries: backlog(3) })}\n`,
    )
    const held = q.acquireQueueLock(join(state, 'merge-queue.lock'), 0)
    assert.ok(held, 'this test holds the consumer flock')
    try {
      const r = spawnSync(process.execPath, [DAEMON, '--once', '--queued-only', '--json'], {
        cwd: repo,
        env,
        encoding: 'utf8',
        timeout: 20_000,
      })
      assert.equal(r.status, 0, r.stderr)
      assert.equal(JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '').status, 'LOCK_BUSY')
      const after = JSON.parse(readFileSync(file, 'utf8')).entries as { state: string }[]
      assert.ok(
        after.every(e => e.state === 'queued'),
        'a busy consumer claims nothing',
      )
    } finally {
      held.release()
    }
  })
})
