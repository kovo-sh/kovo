/**
 * Every settle-time re-queue stamps `requeues[].at` (scripts/lib/merge-train-settlement.mts settle ->
 * merge-train-first-enqueue.mts `settleRequeue`): a RETRY_STATUSES verdict, a binary split's member with no verdict,
 * a neutral verdict, an infra fault, released claims and a reclaimed dead claim. The latest-enqueue readers
 * (merge-train-e2l.mts `latestEnqueueMs`, pressure liveTickets) then count the wait from the re-queue, and the
 * first-enqueue-to-land split still times the ticket once it lands.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(ROOT, 'scripts', 'lib', f)).href
const q = {
  ...(await import(lib('merge-train-queue-store.mts'))),
  ...(await import(lib('merge-train-queue.mjs'))),
  ...(await import(lib('merge-train-settlement.mts'))),
}
const { latestEnqueueMs } = await import(lib('merge-train-e2l.mts'))
const { firstEnqueueToLand } = await import(lib('merge-train-first-enqueue.mts'))

const B = 'agents/requeue-stamp'
const SHA = 'c'.repeat(40)
const DEAD_PID = 2 ** 22 + 12345 // above the default pid_max: never a live process
type Row = {
  at: string
  sha: string
  prevSha: string
  cause: { kind: string }
  prevClaimedAt: string | null
}
type Ticket = {
  branch: string
  state: string
  enqueuedAt: string
  claimedAt: string | null
  claimedBy: unknown
  requeues: Row[]
}

const facts = { nowMs: Date.now(), tipOnMain: () => false, liveDispatcher: () => false }
const ticket = (file: string): Ticket =>
  q.readQueue(file).entries.find((e: Ticket) => e.branch === B)
const claim = (file: string) => q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts })
const pause = () => new Promise(r => setTimeout(r, 5)) // the re-queue stamp is strictly after the claim

async function claimed(
  t: TestContext,
): Promise<{ file: string; claims: Ticket[]; claimAt: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtq-requeue-stamps-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'merge-train-queue.json')
  q.enqueueBranch({ branch: B, sha: SHA }, { file })
  await pause()
  const claims = claim(file)
  assert.deepEqual(
    claims.map((c: Ticket) => c.branch),
    [B],
  )
  const claimAt = ticket(file).claimedAt
  assert.equal(typeof claimAt, 'string')
  await pause()
  return { file, claims, claimAt: claimAt as string }
}

function assertStamped(file: string, claimAt: string, kind: string): void {
  const e = ticket(file)
  assert.equal(e.state, 'queued', kind)
  assert.equal(e.requeues.length, 1, kind)
  const row = e.requeues[0]
  assert.equal(row.cause.kind, kind)
  assert.equal(row.sha, SHA)
  assert.equal(row.prevSha, SHA)
  assert.equal(row.prevClaimedAt, claimAt)
  assert.equal(e.claimedAt, null, `${kind}: the claim moves into the row`)
  assert.ok(Date.parse(row.at) > Date.parse(claimAt), `${kind}: stamped after the claim`)
  assert.ok(Date.parse(row.at) > Date.parse(e.enqueuedAt), `${kind}: enqueuedAt stays the enqueue`)
  assert.equal(latestEnqueueMs(e), Date.parse(row.at), `${kind}: waits since the re-queue`)
}

const results = (status: string, extra: Record<string, unknown> = {}) => [
  { branch: B, sha: SHA, status, ...extra },
]

for (const [kind, rows] of [
  ['retry', results('BASE_MOVED')],
  ['retry', []], // a binary split's member the run named no verdict for (UNRESOLVED)
  ['neutral', results('MAIN_RED')],
  ['infra_retry', results('UNRESOLVED', { outcome: 'infra_fault', sha: '' })],
] as const) {
  test(`applyBatchResults ${kind} (${rows.length ? rows[0].status : 'no row'}) stamps requeues[].at`, async t => {
    const { file, claims, claimAt } = await claimed(t)
    const out = q.applyBatchResults(claims, rows, { file, mainSha: 'd'.repeat(40) })
    assert.deepEqual(out.requeued, [B])
    assertStamped(file, claimAt, kind)
  })
}

test('releaseClaims stamps requeues[].at', async t => {
  const { file, claims, claimAt } = await claimed(t)
  q.releaseClaims(claims, { file })
  assertStamped(file, claimAt, 'released')
})

test('a reclaimed dead claim stamps requeues[].at', async t => {
  const { file, claimAt } = await claimed(t)
  q.withQueue(file, (d: { entries: Ticket[] }) => {
    d.entries.find(e => e.branch === B)!.claimedBy = DEAD_PID
  })
  const again = claim(file) // reclaims the dead claim, then claims it afresh
  assert.deepEqual(
    again.map((c: Ticket) => c.branch),
    [B],
  )
  const row = ticket(file).requeues[0]
  assert.equal(ticket(file).requeues.length, 1)
  assert.equal(row.cause.kind, 'reclaimed')
  assert.equal(row.prevClaimedAt, claimAt)
  assert.ok(Date.parse(ticket(file).claimedAt as string) >= Date.parse(row.at))
})

test('a re-queued ticket that lands is timed across both attempts (never excluded)', async t => {
  const { file, claims } = await claimed(t)
  q.releaseClaims(claims, { file })
  await pause()
  claim(file)
  await pause()
  assert.equal(q.markLanded(B, SHA, { file }), true)
  const s = firstEnqueueToLand(q.readQueue(file).entries, 0, Date.now() + 1000)
  assert.equal(s.landed, 1)
  assert.equal(s.excluded, 0)
  assert.equal(s.requeues, 1)
})
