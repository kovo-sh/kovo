/**
 * DJ-PROCESS-V3 stream 2: PMR fix-forward dispatch dedup (post-merge-p0-group.mts `foldLeadPid`, wired into
 * post-merge-p0-dispatch.mts `dispatchOpenP0s`) and the merge-train consumer stall watchdog
 * (merge-train-stall-watchdog.mts: pure verdict + the real CLI against a temp queue state dir).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type FixTargetP0, foldLeadPid } from '../scripts/lib/post-merge-p0-group.mts'
import { type P0DispatchOutcome } from '../scripts/lib/post-merge-p0-outcome.mts'
import {
  CONSUMER_STALLED,
  consumerStallInput,
  evaluateConsumerStall,
} from '../scripts/lib/merge-train-stall-watchdog.mts'
import { STANDING_CONSUMER_FILE } from '../scripts/lib/merge-train-standing-consumer.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const WATCHDOG = join(ROOT, 'scripts/lib/merge-train-stall-watchdog.mts')
const MIN = 60_000

// ── PMR dispatch dedup ───────────────────────────────────────────────────────────────────────────────────────────

const LANDING = { base: 'a'.repeat(40), head: 'b'.repeat(40), branch: 'agents/app-a-feature' }
const p0 = (id: string, over: Partial<FixTargetP0> = {}): FixTargetP0 & { id: string } => ({
  id,
  file: 'scripts/lib/app-a.mts',
  ...LANDING,
  ...over,
})
const owned = (pid: number): P0DispatchOutcome => ({
  id: 'pmr-000000000001',
  stream: 'fix-p0-pmr-000000000001',
  status: 'owned',
  pid,
})
const lead = p0('pmr-000000000001')

/** Members of one group: how many concurrent `fix-p0-*` workers the pass spawns (lead's live one + unfolded). */
const activeWorkers = (led: P0DispatchOutcome, members: Array<FixTargetP0 & { id: string }>) =>
  1 + members.filter(m => foldLeadPid(led, lead, m, null, false) === null).length

test('same Revert-of landing + overlapping file: the second PMR finding folds behind the live fix (1 worker)', () => {
  const second = p0('pmr-000000000002')
  assert.equal(foldLeadPid(owned(4242), lead, second, null, false), 4242)
  assert.equal(activeWorkers(owned(4242), [second]), 1)
})

test('disjoint files or a different Revert-of landing still dispatch in parallel', () => {
  const disjoint = p0('pmr-000000000003', { file: 'scripts/lib/app-b.mts' })
  const otherHead = p0('pmr-000000000004', { head: 'c'.repeat(40) })
  const otherBranch = p0('pmr-000000000005', { branch: 'agents/app-b-feature' })
  for (const m of [disjoint, otherHead, otherBranch])
    assert.equal(foldLeadPid(owned(4242), lead, m, null, false), null, m.id)
  assert.equal(activeWorkers(owned(4242), [disjoint, otherHead, otherBranch]), 4)
})

test('kernel siblings (one review, one branch) fold behind the live fix on disjoint files, same landing only', () => {
  const disjoint = p0('pmr-000000000003', { file: 'scripts/lib/app-b.mts' })
  assert.equal(foldLeadPid(owned(4242), lead, disjoint, null, true), 4242)
  const otherLanding = p0('pmr-000000000004', { head: 'c'.repeat(40) })
  assert.equal(foldLeadPid(owned(4242), lead, otherLanding, null, true), null)
})

test('fails closed: an empty file or landing range never folds; a failed lead never absorbs a member', () => {
  const noFile = { ...lead, file: '' }
  assert.equal(foldLeadPid(owned(7), noFile, { ...noFile }, null, false), null)
  const noRange = { ...lead, base: '', head: '' }
  assert.equal(foldLeadPid(owned(7), noRange, { ...noRange }, null, false), null)
  const failed: P0DispatchOutcome = { ...owned(7), status: 'error', reason: 'spawn' }
  assert.equal(foldLeadPid(failed, lead, p0('pmr-000000000002'), null, false), null)
})

test('a lead dispatched this pass, or a still-bound p0_grouped row, keeps folding as before', () => {
  const dispatched: P0DispatchOutcome = {
    ...owned(0),
    status: 'dispatched',
    pid: 99,
    argv: [],
    stalled: null,
  }
  const disjoint = p0('pmr-000000000003', { file: 'scripts/lib/app-b.mts' })
  assert.equal(foldLeadPid(dispatched, lead, disjoint, null, false), 99)
  const bound = { lead: lead.id, stream: 'fix-p0-pmr-000000000001', leadPid: 55, ts: '' }
  assert.equal(foldLeadPid(owned(7), lead, disjoint, bound, false), 55)
  assert.equal(
    foldLeadPid(owned(7), lead, disjoint, { ...bound, lead: 'pmr-00000000000f' }, false),
    null,
  )
})

// ── Merge-train consumer stall watchdog ──────────────────────────────────────────────────────────────────────────

const NOW = Date.parse('2026-12-20T12:00:00Z')
const input = (queued: number, inFlight: number, ageMin: number, consumerPid: number | null) => ({
  nowMs: NOW,
  queued,
  inFlight,
  oldestQueuedAtMs: NOW - ageMin * MIN,
  consumerPid,
})

test('watchdog: queued=12 inFlight=0 ageMin=12 -> MERGE_TRAIN_CONSUMER_STALLED (idle_queue)', () => {
  const v = evaluateConsumerStall(input(12, 0, 12, 4242))
  assert.equal(v.kind, 'stalled')
  assert.ok(v.kind === 'stalled' && v.code === CONSUMER_STALLED && v.cause === 'idle_queue')
  assert.equal(v.ageMin, 12)
})

test('watchdog: a dead consumer with ready tickets and nothing in flight is stalled at any age', () => {
  const v = evaluateConsumerStall(input(3, 0, 1, null))
  assert.ok(v.kind === 'stalled' && v.cause === 'consumer_dead')
})

test('watchdog: healthy when queued=0, inFlight>0, or ageMin<10 with a live consumer', () => {
  assert.deepEqual(
    [input(0, 0, 30, null), input(12, 2, 30, null), input(12, 0, 9, 4242)].map(i => {
      const v = evaluateConsumerStall(i)
      return v.kind === 'healthy' ? v.reason : v.cause
    }),
    ['queue_empty', 'in_flight', 'young_queue'],
  )
})

test('watchdog input: operator-held tickets are not ready; an unreadable enqueue time fails closed', () => {
  const at = new Date(NOW - MIN).toISOString()
  const q = {
    entries: [
      { branch: 'agents/a', state: 'queued', enqueuedAt: at },
      { branch: 'agents/held', state: 'queued', enqueuedAt: at },
      { branch: 'agents/dep', state: 'queued', enqueuedAt: at },
    ],
    holds: [{ branch: 'agents/held', untilLanded: 'agents/dep', at, reason: '' }],
  }
  const i = consumerStallInput(q as never, 1, NOW, () => true)
  assert.equal(i.queued, 2)
  const torn = consumerStallInput(
    { entries: [{ branch: 'x', state: 'queued' }] },
    1,
    NOW,
    () => true,
  )
  assert.equal(torn.oldestQueuedAtMs, null)
  assert.ok(evaluateConsumerStall(torn).kind === 'stalled')
})

function stateDir(t: { after: (fn: () => void) => void }, entries: object[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-train-watchdog-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(
    join(dir, 'merge-train-queue.json'),
    JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }),
  )
  return dir
}
const runCli = (dir: string) =>
  spawnSync(process.execPath, [WATCHDOG, '--json'], {
    env: { ...process.env, KOVO_STATE_DIR: dir },
    encoding: 'utf8',
  })
const ticket = (branch: string, state: string, ageMin: number) => ({
  branch,
  sha: 'f'.repeat(40),
  state,
  enqueuedAt: new Date(Date.now() - ageMin * MIN).toISOString(),
})

test('CLI (real process): 12 aged queued tickets, nothing in flight, no consumer -> exit 1 STALLED', t => {
  const dir = stateDir(
    t,
    Array.from({ length: 12 }, (_, i) => ticket(`agents/s${i}`, 'queued', 12)),
  )
  const r = runCli(dir)
  assert.equal(r.status, 1, r.stderr)
  const v = JSON.parse(r.stdout)
  assert.equal(v.code, CONSUMER_STALLED)
  assert.equal(v.cause, 'consumer_dead')
  assert.equal(v.queued, 12)
  assert.equal(v.inFlight, 0)
  assert.equal(v.ageMin, 12)
})

test('CLI (real process): empty queue / in-flight ticket -> exit 0; live consumer splits young vs aged', t => {
  assert.equal(runCli(stateDir(t, [])).status, 0)
  // A live claimer (this test process) holds the in-flight ticket; a dead or absent claimer is not work in flight.
  const busy = stateDir(t, [
    ticket('agents/a', 'queued', 30),
    { ...ticket('agents/b', 'in_flight', 1), claimedBy: process.pid },
  ])
  assert.equal(JSON.parse(runCli(busy).stdout).reason, 'in_flight')
  // A live process whose argv runs `merge-queue-daemon.mjs --daemon` (the standing consumer's /proc identity),
  // backgrounded by a synchronous shell (self-exits after 30s; killed in teardown).
  const script =
    '"$1" -e "setTimeout(() => {}, 30000)" /x/merge-queue-daemon.mjs --daemon >/dev/null 2>&1 & echo $!'
  const bg = spawnSync('sh', ['-c', script, 'sh', process.execPath], { encoding: 'utf8' })
  const daemon = { pid: Number(bg.stdout.trim()) }
  assert.ok(daemon.pid > 0, bg.stderr)
  t.after(() => process.kill(daemon.pid, 'SIGKILL'))
  // The forked shell execs node asynchronously: wait for the consumer identity to appear in /proc.
  const cmdline = () => readFileSync(`/proc/${daemon.pid}/cmdline`, 'utf8')
  while (!cmdline().includes('--daemon')) spawnSync('sleep', ['0.02'])
  const register = (dir: string) =>
    writeFileSync(
      join(dir, STANDING_CONSUMER_FILE),
      JSON.stringify({ pid: daemon.pid, host: hostname(), at: new Date().toISOString() }),
    )
  const young = stateDir(t, [ticket('agents/a', 'queued', 2)])
  register(young)
  const y = runCli(young)
  assert.equal(y.status, 0, y.stdout)
  assert.equal(JSON.parse(y.stdout).reason, 'young_queue')
  const aged = stateDir(t, [ticket('agents/a', 'queued', 12)])
  register(aged)
  const a = runCli(aged)
  assert.equal(a.status, 1, a.stdout)
  assert.equal(JSON.parse(a.stdout).cause, 'idle_queue')
  assert.equal(JSON.parse(a.stdout).consumerPid, daemon.pid)
})
