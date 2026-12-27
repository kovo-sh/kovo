/**
 * Merge-train re-queue budget vs a branch-caused infra fault that repeats every cycle. merge-batch settles a preflight
 * R3-05 review timeout, an OOM / timed-out gate (rc 137 / 124) and a refused landing push through fault(), i.e. a
 * GATE_UNAVAILABLE / FF_FAILED row with `outcome: 'infra_fault'`. The queue must not refund such a fault forever: a
 * ticket whose same head infra-faults on every claim has to leave `queued` (failed / escalated) after a bounded
 * number of cycles, and a draining consumer has to stop re-gating it.
 * Clean twins: one transient infra fault still costs no attempt (the ticket lands on its next claim), and a plain
 * GATE_UNAVAILABLE row without the infra_fault outcome keeps its MAX_ATTEMPTS bound.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = {
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href)),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(
    pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
  )),
  ...(await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)),
}

const SHA = 'c'.repeat(40)
const MAIN = 'd'.repeat(40)
const BRANCH = 'agents/kernel-wide-diff'
/** Generous ceiling: a bounded budget settles far below it; an unbounded refund never does. */
const CYCLE_CEILING = 4 * q.MAX_ATTEMPTS + 4

type Entry = { branch: string; state: string; attempts: number; status: string | null }

function queueFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-infra-requeue-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  q.enqueueBranch({ branch: BRANCH, sha: SHA }, { file })
  return file
}

/** The exact row merge-batch fault() writes for a preflight R3-05 review the wall clock SIGKILLed. */
const reviewTimeoutRow = {
  branch: BRANCH,
  status: 'GATE_UNAVAILABLE',
  sha: SHA,
  note: 'preflight R3-05 review faulted: review child timed out (SIGKILL)',
  outcome: 'infra_fault',
}
/** The row fault(tickets, 'landing_push', ...) writes when origin refuses the push every time. */
const pushRefusedRow = {
  branch: BRANCH,
  status: 'FF_FAILED',
  sha: SHA,
  note: 'LANDING_PUSH_BLOCKED: origin refused the push (protected ref)',
  outcome: 'infra_fault',
}

function entry(file: string): Entry {
  return q.readQueue(file).entries.find((e: Entry) => e.branch === BRANCH)
}

/** Claim -> settle with `row` until the ticket leaves `queued` or the ceiling is hit. */
function cycleUntilSettled(file: string, row: Record<string, unknown>) {
  let cycles = 0
  while (cycles < CYCLE_CEILING) {
    const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
    if (!claimed.length) break
    cycles += 1
    q.applyBatchResults(claimed, [row], { file, mainSha: MAIN })
  }
  return cycles
}

for (const [label, row] of [
  ['preflight review timeout', reviewTimeoutRow],
  ['refused landing push', pushRefusedRow],
] as const) {
  test(`a ${label} infra fault repeating on the same head is not re-queued forever`, t => {
    const file = queueFile(t)
    const cycles = cycleUntilSettled(file, row)
    const e = entry(file)
    assert.notEqual(
      e.state,
      'queued',
      `after ${cycles} identical infra-fault cycles the ticket is still queued (attempts=${e.attempts}, ` +
        `status=${e.status}): the refund never lets it reach a terminal state`,
    )
    assert.ok(cycles < CYCLE_CEILING, `ticket re-gated ${cycles} times without settling`)
  })
}

test('a draining consumer stops re-gating a ticket whose every cycle infra-faults', async t => {
  const file = queueFile(t)
  const dir = dirname(file)
  let ran = 0
  const r = await q.drainRollingTrain(
    { base: 'main' },
    {
      file,
      lockPath: join(dir, 'consumer.lock'),
      redLock: join(dir, 'main-red.lock'),
      stopped: () => false,
      coalesce: async () => ({
        waitedMs: 0,
        queued: 1,
        feeders: null,
        targetBatchSize: 4,
        reason: 'disabled' as const,
      }),
      codeFreshness: { check: () => ({ stale: false }) },
      runCycle: async () => {
        if (ran >= CYCLE_CEILING) return { error: `still re-gating after ${ran} cycles` }
        const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
        if (!claimed.length) return { dequeued: 0 }
        ran += 1
        const settled = q.applyBatchResults(claimed, [reviewTimeoutRow], { file, mainSha: MAIN })
        return {
          dequeued: claimed.length,
          merged: 0,
          queue: { settled },
          gateCalls: 1,
          landings: 0,
        }
      },
    },
  )
  assert.notEqual(r.status, 'CYCLE_FAILED', `drain never terminated on its own: ${r.error}`)
  assert.equal(r.status, 'DRAINED')
})

test('clean twin: one transient infra fault costs no attempt and the ticket lands next claim', t => {
  const file = queueFile(t)
  const [first] = q.dequeueReadyBatch({ file, soloSlots: 4 })
  assert.equal(first.attempts, 1)
  const s1 = q.applyBatchResults([first], [reviewTimeoutRow], { file, mainSha: MAIN })
  assert.deepEqual(s1.requeued, [BRANCH])
  assert.equal(entry(file).attempts, 0, 'a transient infra fault is refunded')
  const [second] = q.dequeueReadyBatch({ file, soloSlots: 4 })
  const s2 = q.applyBatchResults(
    [second],
    [{ branch: BRANCH, status: 'MERGED', sha: 'e'.repeat(40), note: 'gated', outcome: 'pass' }],
    { file, mainSha: MAIN },
  )
  assert.deepEqual(s2.landed, [BRANCH])
})

test('clean twin: a GATE_UNAVAILABLE row without the infra_fault outcome stays MAX_ATTEMPTS-bounded', t => {
  const file = queueFile(t)
  const { outcome: _drop, ...plain } = reviewTimeoutRow
  const cycles = cycleUntilSettled(file, { ...plain, outcome: 'violation' })
  assert.equal(cycles, q.MAX_ATTEMPTS)
  assert.equal(entry(file).state, 'failed')
})
