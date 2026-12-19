/**
 * check-post-merge-review --fail-on-open --snapshot-pending-wait (real process, temp ledger):
 *   - reviews pending at gate start are waited on; reviews started later never block (ignoredConcurrentPending);
 *   - an open P0, a review_error, a malformed ledger line, or a snapshot review past its orphan backstop fails closed;
 *   - without the flag, --fail-on-open still fails on any pending review.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const CHECK = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'check-post-merge-review.mts',
)

const range = (reviewId: string) => ({
  reviewId,
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  landed: ['agents/x'],
})
const started = (reviewId: string, ts = new Date().toISOString()) => ({
  kind: 'review_started',
  ...range(reviewId),
  backstopSec: 1830,
  ts,
})
const done = (reviewId: string) => ({
  kind: 'review_done',
  ...range(reviewId),
  verdict: 'PASS',
  findings: 0,
  openP0: 0,
  ts: new Date().toISOString(),
})
const errored = (reviewId: string) => ({
  kind: 'review_error',
  gateFailures: [],
  ...range(reviewId),
  reason: 'boom',
  errorClass: 'review_failed',
  ts: new Date().toISOString(),
})
const openP0 = (reviewId: string) => ({
  kind: 'finding',
  id: `pmr-${reviewId}`,
  reviewId,
  severity: 'P0',
  ruleId: 'R1',
  file: 'src/a.ts',
  line: 1,
  edge: null,
  proof: 'p',
  branch: 'agents/x',
  blame: '',
  landed: ['agents/x'],
  base: 'a'.repeat(40),
  head: 'b'.repeat(40),
  status: 'open',
  ts: new Date().toISOString(),
})

function setup(t: TestContext, initial: object[]) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-pmr-snap-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const ledger = join(stateDir, 'post-merge-reviews.jsonl')
  const append = (...rows: Array<object | string>) =>
    appendFileSync(
      ledger,
      rows.map(r => `${typeof r === 'string' ? r : JSON.stringify(r)}\n`).join(''),
    )
  append(...initial)
  return { stateDir, append }
}

interface GateJson {
  ok: boolean
  openP0Count: number
  malformed: number
  reviewErrors: unknown[]
  snapshotPendingWait: {
    initialPendingIds: string[]
    waitingOn: string[]
    orphanedSnapshotIds: string[]
    ignoredConcurrentPending: string[]
  }
}

/** Spawn the gate, run `after` once it reports its snapshot, resolve its exit + JSON. */
async function runGate(
  t: TestContext,
  stateDir: string,
  after: () => void,
): Promise<{ code: number | null; json: GateJson }> {
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [CHECK, '--fail-on-open', '--snapshot-pending-wait', '--json', '--state-dir', stateDir],
    { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: process.env.PATH, HOME: stateDir } },
  )
  let stdout = ''
  let stderr = ''
  let fired = false
  child.stdout!.on('data', d => (stdout += d))
  child.stderr!.on('data', d => {
    stderr += d
    if (!fired && stderr.includes('snapshot: waiting on')) {
      fired = true
      after()
    }
  })
  const code = await new Promise<number | null>(r => child.on('close', c => r(c)))
  assert.ok(fired, `gate never reported its snapshot:\n${stderr}`)
  return { code, json: JSON.parse(stdout) as GateJson }
}

test('a pre-existing pending review is waited on; reviews started after the snapshot never block', async t => {
  const { stateDir, append } = setup(t, [started('rv-old')])
  const res = await runGate(t, stateDir, () => {
    append(started('rv-new'))
    setTimeout(() => append(done('rv-old')), 50)
  })
  assert.equal(res.code, 0, JSON.stringify(res.json))
  assert.equal(res.json.ok, true)
  assert.deepEqual(res.json.snapshotPendingWait.initialPendingIds, ['rv-old'])
  assert.deepEqual(res.json.snapshotPendingWait.ignoredConcurrentPending, ['rv-new'])
  assert.deepEqual(res.json.snapshotPendingWait.waitingOn, [])
})

test('a review_error recorded while waiting fails closed', async t => {
  const { stateDir, append } = setup(t, [started('rv-old')])
  const res = await runGate(t, stateDir, () => append(errored('rv-old')))
  assert.equal(res.code, 1)
  assert.equal(res.json.ok, false)
  assert.equal(res.json.reviewErrors.length, 1)
})

test('an open P0 from a concurrent review discovered while waiting fails closed', async t => {
  const { stateDir, append } = setup(t, [started('rv-old')])
  const res = await runGate(t, stateDir, () => append(started('rv-new'), openP0('rv-new')))
  assert.equal(res.code, 1)
  assert.equal(res.json.openP0Count, 1)
})

test('a malformed ledger line appended while waiting fails closed', async t => {
  const { stateDir, append } = setup(t, [started('rv-old')])
  const res = await runGate(t, stateDir, () => append('{not json'))
  assert.equal(res.code, 1)
  assert.equal(res.json.malformed, 1)
})

test('a pre-existing open P0 or orphaned snapshot review fails closed without waiting', async t => {
  const p0 = setup(t, [started('rv-old'), openP0('rv-old')])
  const a = await runGate(t, p0.stateDir, () => {})
  assert.equal(a.code, 1)
  assert.equal(a.json.openP0Count, 1)
  const stale = setup(t, [{ ...started('rv-stale', '2020-01-01T00:00:00.000Z'), backstopSec: 1 }])
  const b = await runGate(t, stale.stateDir, () => {})
  assert.equal(b.code, 1)
  assert.deepEqual(b.json.snapshotPendingWait.orphanedSnapshotIds, ['rv-stale'])
})

test('without --snapshot-pending-wait, --fail-on-open still fails on any pending review', t => {
  const { stateDir } = setup(t, [started('rv-old')])
  const r = spawnSync(
    process.execPath,
    [CHECK, '--fail-on-open', '--json', '--state-dir', stateDir],
    { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: stateDir }, timeout: 4000 },
  )
  assert.equal(r.status, 1)
  assert.equal(JSON.parse(r.stdout).pending.length, 1)
  assert.equal(JSON.parse(r.stdout).snapshotPendingWait, undefined)
})

test('--snapshot-pending-wait without --fail-on-open is a usage error', () => {
  const r = spawnSync(process.execPath, [CHECK, '--list-open', '--snapshot-pending-wait'], {
    encoding: 'utf8',
    timeout: 4000,
  })
  assert.equal(r.status, 2)
})
