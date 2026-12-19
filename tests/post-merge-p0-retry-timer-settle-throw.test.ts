/**
 * The unowned post-merge P0 retry timer never wedges, and its retries are bounded (QA bug-hunt 12c462955).
 * scripts/lib/post-merge-p0-retry-timer.mts: a throw while settling a retry (EMFILE, ENOSPC ...) or inside a pass
 * listener is ledgered as `p0_dispatch_error` with its error text and the next due tick still starts a pass;
 * scripts/lib/post-merge-p0-retry-schedule.mts: a start-failure streak at `p0RetryMaxFailures` is exhausted, logged
 * POST_MERGE_P0_UNOWNED once, and never retried by the timer again.
 * Hermetic: temp state dir + injected pass spawn (an EventEmitter child), no git repo, no real dispatcher.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { type spawn } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  p0RetryBudgets,
  p0RetryLine,
  p0RetryMaxFailures,
  p0RetrySchedule,
} from '../scripts/lib/post-merge-p0-retry-schedule.mts'
import { createP0RetryTimer } from '../scripts/lib/post-merge-p0-retry-timer.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const ID = 'pmr-5e771e7f0000'
const MIN = 60_000
const PERIOD = 3 * MIN

const errno = (code: string) =>
  Object.assign(new Error(`${code}: simulated fault, open 'x'`), { code })

function setup(t: TestContext) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0-retry-throw-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const finding: ledger.FindingRecord = {
    kind: 'finding',
    id: ID,
    reviewId: 'r1',
    severity: 'P0',
    ruleId: 'R6',
    file: 'src/feature.ts',
    line: 1,
    edge: null,
    proof: 'p',
    branch: null,
    blame: '',
    landed: [],
    base: 'a'.repeat(40),
    head: 'b'.repeat(40),
    status: 'open',
    ts: new Date().toISOString(),
  }
  ledger.appendLedger(ledger.ledgerPath(stateDir), [finding])
  return { stateDir, env: { ...process.env, [p0.AUTODISPATCH_ENV]: '1' } }
}

const errorRows = (stateDir: string) =>
  ledger
    .readLedger(ledger.ledgerPath(stateDir))
    .records.filter(r => r.kind === 'p0_dispatch_error' && r.id === ID)
const reasons = (stateDir: string) =>
  errorRows(stateDir).map(r => (r.kind === 'p0_dispatch_error' ? r.reason : ''))

/** Timer with a fake detached pass (exits 0 at once, optionally ledgering a failed start) and injectable faults. */
function harness(t: TestContext, fx: ReturnType<typeof setup>, opts: { passFails?: boolean } = {}) {
  const clock = { offset: 0 }
  const faults = { now: null as Error | null, log: null as { match: RegExp; err: Error } | null }
  const logs: string[] = []
  let passes = 0
  const passSpawn = (() => {
    passes++
    const child = Object.assign(new EventEmitter(), { pid: 4_242, unref() {} })
    setImmediate(() => {
      if (opts.passFails)
        ledger.appendLedger(ledger.ledgerPath(fx.stateDir), [
          {
            kind: 'p0_dispatch_error',
            id: ID,
            stream: p0.p0Stream(ID),
            reason: 'dispatcher exited before its start marker',
            ts: new Date(Date.now() + clock.offset).toISOString(),
          },
        ])
      child.emit('exit', 0, null)
    })
    return child
  }) as unknown as typeof spawn
  const timer = createP0RetryTimer({
    repo: fx.stateDir,
    stateDir: fx.stateDir,
    env: fx.env,
    log: m => {
      const f = faults.log
      if (f && f.match.test(m)) {
        faults.log = null
        throw f.err
      }
      logs.push(m)
    },
    spawn: passSpawn,
    now: () => {
      const f = faults.now
      faults.now = null
      if (f) throw f
      return Date.now() + clock.offset
    },
    isAlive: () => false,
  })
  t.after(() => timer.stop())
  return { clock, faults, logs, timer, passes: () => passes }
}

test('a settle that throws EMFILE is ledgered and the next due tick still starts a pass', async t => {
  const fx = setup(t)
  const h = harness(t, fx)
  // The first tick's own due-check reads the clock; the settle after the pass exits is the next read.
  const tick = h.timer.tick()
  h.faults.now = errno('EMFILE')
  await tick // resolves: the throw did not wedge the in-flight promise
  assert.equal(h.passes(), 1)
  const [reason] = reasons(fx.stateDir)
  assert.match(reason ?? '', /^retry settle threw: EMFILE: simulated fault/)
  assert.ok(
    h.logs.some(l =>
      /^P0_RETRY_ERROR ids=\S+ reason=retry settle threw: EMFILE.* ledgered$/.test(l),
    ),
  )
  const status = readFileSync(ledger.p0LogPath(fx.stateDir), 'utf8')
  assert.doesNotMatch(status, /outcome=/, 'the settle never got to log an outcome')
  h.clock.offset = PERIOD - 10_000
  await h.timer.tick()
  assert.equal(h.passes(), 1, 'the ledgered error counts toward the backoff')
  h.clock.offset = PERIOD + 1_000
  await h.timer.tick()
  assert.equal(h.passes(), 2, 'the timer is not wedged: the next due tick starts a pass')
})

test('a listener throw (started log ENOSPC) is ledgered and the timer keeps retrying', async t => {
  const fx = setup(t)
  const h = harness(t, fx)
  h.faults.log = { match: /pass=started/, err: errno('ENOSPC') }
  await h.timer.tick()
  assert.equal(h.passes(), 1)
  assert.match(
    reasons(fx.stateDir)[0] ?? '',
    /^retry started listener threw: ENOSPC: simulated fault/,
  )
  assert.ok(
    h.logs.some(l => /outcome=unowned claim=unowned exit=0/.test(l)),
    'the pass still settled',
  )
  h.clock.offset = PERIOD + 1_000
  await h.timer.tick()
  assert.equal(h.passes(), 2)
})

test('a failed-start listener that throws still resolves the tick and keeps the timer scheduled', async t => {
  const fx = setup(t)
  const h = harness(t, fx)
  const throwingSpawn = (() => {
    throw errno('EMFILE')
  }) as unknown as typeof spawn
  const timer = createP0RetryTimer({
    repo: fx.stateDir,
    stateDir: fx.stateDir,
    env: fx.env,
    log: m => {
      if (m.startsWith('POST_MERGE_P0_UNOWNED')) throw errno('ENOSPC')
      h.logs.push(m)
    },
    spawn: throwingSpawn,
    now: () => Date.now() + h.clock.offset,
    isAlive: () => false,
  })
  t.after(() => timer.stop())
  await timer.tick()
  const rs = reasons(fx.stateDir)
  assert.match(rs[0] ?? '', /^retry pass did not start: EMFILE/)
  assert.match(rs[1] ?? '', /^retry failed listener threw: ENOSPC/)
  h.clock.offset = 10 * PERIOD
  await timer.tick()
  assert.equal(reasons(fx.stateDir).length, 4, 'the next due tick ran again')
})

test('a streak at the bound is exhausted: POST_MERGE_P0_UNOWNED once, no further retry', async t => {
  const b = p0RetryBudgets({})
  const max = p0RetryMaxFailures(b)
  // Derived from the registered budgets: every doubling step up to the cap (3, 6, 12, 24, 30 min), then exhausted.
  assert.equal(max, 6)
  const anchor = { failures: max, anchorMs: 0 }
  assert.deepEqual(p0RetrySchedule(anchor, 10 ** 12, b), {
    kind: 'exhausted',
    attempt: max + 1,
    maxFailures: max,
  })
  assert.equal(p0RetrySchedule({ failures: max - 1, anchorMs: 0 }, 10 ** 12, b).kind, 'due')
  assert.equal(
    p0RetryLine(ID, { kind: 'exhausted', attempt: 7, maxFailures: 6 }),
    `P0_RETRY id=${ID} attempt=7 next_in=never exhausted=6`,
  )
  const fx = setup(t)
  const old = new Date(Date.now() - 600 * MIN).toISOString()
  ledger.appendLedger(
    ledger.ledgerPath(fx.stateDir),
    Array.from({ length: max - 1 }, () => ({
      kind: 'p0_dispatch_error' as const,
      id: ID,
      stream: p0.p0Stream(ID),
      reason: 'earlier start failure',
      ts: old,
    })),
  )
  const h = harness(t, fx, { passFails: true })
  await h.timer.tick()
  assert.equal(h.passes(), 1, `attempt ${max} at the bound still runs`)
  const unowned = h.logs.filter(l => l.startsWith(`POST_MERGE_P0_UNOWNED id=${ID} `))
  assert.deepEqual(unowned, [
    `POST_MERGE_P0_UNOWNED id=${ID} stream=${p0.p0Stream(ID)} reason=retry streak exhausted after ${max} start ` +
      `failures; P0_RETRY id=${ID} attempt=${max + 1} next_in=never exhausted=${max}`,
  ])
  for (const offset of [PERIOD + 1_000, 60 * MIN, 24 * 60 * MIN]) {
    h.clock.offset = offset
    await h.timer.tick()
  }
  assert.equal(h.passes(), 1, 'an exhausted streak is never retried by the timer')
  assert.equal(h.logs.filter(l => l.startsWith('POST_MERGE_P0_UNOWNED')).length, 1, 'logged once')
})
