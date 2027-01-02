/**
 * A same-head re-arm of a failed ticket (main moved) stamps its own `enqueuedAt`: enqueue-to-land and queue-wait count
 * from the re-arm, not from the hours the ticket sat failed. `firstEnqueuedAt` and the `requeues` row keep the first
 * enqueue. Clean twin: a refused same-head enqueue (main unmoved) leaves `enqueuedAt` unchanged.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}

const BRANCH = 'agents/rearm-enqueued-at'
const SHA = 'a'.repeat(40)
const MAIN_A = 'b'.repeat(40)
const MAIN_B = 'c'.repeat(40)
const T0 = '2026-12-18T02:01:33.000Z'
const T1 = '2026-12-18T03:00:00.000Z'
const T2 = '2026-12-18T04:04:00.000Z'

type Ticket = {
  state: string
  enqueuedAt: string
  firstEnqueuedAt: string
  requeues: { at: string; sha: string }[]
}

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rearm-enqueued-at-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const enqueue = (at: string, mainSha?: string) =>
    q.enqueueBranch(
      { branch: BRANCH, sha: SHA, ...(mainSha ? { mainSha } : {}) },
      { file, env, now: () => at },
    )
  const ticket = (): Ticket =>
    q.readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)
  assert.equal(enqueue(T0).enqueued, true)
  q.markFailed(BRANCH, SHA, { file, status: 'GATE_FAILED', reason: 'gate red', mainSha: MAIN_A })
  assert.equal(ticket().state, 'failed')
  return { enqueue, ticket }
}

test('same-head re-arm after main moved stamps enqueuedAt; firstEnqueuedAt keeps the first enqueue', t => {
  const { enqueue, ticket } = setup(t)
  assert.equal(enqueue(T2, MAIN_B).enqueued, true)
  const tk = ticket()
  assert.equal(tk.state, 'queued')
  assert.equal(tk.enqueuedAt, T2)
  assert.equal(tk.firstEnqueuedAt, T0)
  assert.equal(tk.requeues.length, 1)
  assert.equal(tk.requeues[0]?.at, T2)
  assert.equal(tk.requeues[0]?.sha, SHA)
})

test('refused same-head enqueue (main unmoved) leaves enqueuedAt unchanged', t => {
  const { enqueue, ticket } = setup(t)
  assert.equal(enqueue(T1, MAIN_A).enqueued, false)
  const tk = ticket()
  assert.equal(tk.state, 'failed')
  assert.equal(tk.enqueuedAt, T0)
  assert.equal(tk.firstEnqueuedAt, T0)
  assert.equal(tk.requeues.length, 0)
})
