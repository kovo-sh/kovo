/**
 * A hold set before its held branch has a ticket (scripts/lib/merge-train-hold-sweep.mts `holdVerdict`): the real
 * `merge-train-queue.mjs hold --branch B --until-landed A` CLI records it while B has no ticket, consumer ticks keep
 * it (never a `no_ticket` release), and once B queues it is not claimable until A lands.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = {
  ...(await import(pathToFileURL(QUEUE).href)),
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}
const hs = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-hold-sweep.mts')).href
)

const A = 'agents/target-a'
const B = 'agents/held-b'
const HOUR = 3_600_000
type Entry = { branch: string; state: string }
const facts = (nowMs: number) => ({ nowMs, tipOnMain: () => false, liveDispatcher: () => false })

test('a pre-ticket hold survives sweeps and keeps B unclaimable until A lands', t => {
  const state = mkdtempSync(join(tmpdir(), 'kovo-hold-pre-ticket-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const file = q.queuePath(env)
  const host = { host: hostname(), ssh: 'train', repo: state } // this host is the train host
  writeFileSync(join(state, 'merge-train-host.json'), `${JSON.stringify(host)}\n`)
  const r = spawnSync(process.execPath, [QUEUE, 'hold', '--branch', B, '--until-landed', A], {
    cwd: state,
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
  const at = Date.parse(q.readQueue(file).holds[0].at)
  const tick = (nowMs: number) =>
    q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts(nowMs) }).map((e: Entry) => e.branch)

  // B has no ticket: the sweep keeps the hold.
  assert.deepEqual(hs.sweepHolds(q.readQueue(file), facts(at)), [])
  assert.deepEqual(tick(at), [])
  assert.equal(q.readQueue(file).holds.length, 1)

  // B queues later: still held while A is not landed.
  q.enqueueBranch({ branch: B, sha: 'b'.repeat(40) }, { file })
  assert.deepEqual(tick(at + HOUR), [])
  q.enqueueBranch({ branch: A, sha: 'a'.repeat(40) }, { file })
  const claimed = q.dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts(at + HOUR) })
  assert.deepEqual(
    claimed.map((e: Entry) => e.branch),
    [A],
  )
  assert.equal(q.markLanded(A, 'a'.repeat(40), { file }), true)
  assert.deepEqual(tick(at + 2 * HOUR), [B])
  assert.deepEqual(q.readQueue(file).holds, [])
})

test('a pre-ticket hold whose target never shows up still expires at 72 h', t => {
  const state = mkdtempSync(join(tmpdir(), 'kovo-hold-pre-ticket-exp-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const file = join(state, 'merge-train-queue.json')
  q.setHold(B, A, '', file)
  const at = Date.parse(q.readQueue(file).holds[0].at)
  assert.deepEqual(hs.holdVerdict(q.readQueue(file).holds[0], [], facts(at + 30 * HOUR)), {
    kind: 'stale',
    ageH: 30,
  })
  assert.deepEqual(hs.sweepHolds(q.readQueue(file), facts(at + 73 * HOUR)), [
    `HOLD_EXPIRED branch=${B} until-landed=${A} age_h=73`,
  ])
})

test('a re-slice held until the branch it replaces landed is claimable, unless that branch is mid-landing', t => {
  const claims = (running: boolean) => {
    const state = mkdtempSync(join(tmpdir(), 'kovo-hold-reslice-'))
    t.after(() => rmSync(state, { recursive: true, force: true }))
    const file = join(state, 'merge-train-queue.json')
    const claim = () =>
      q
        .dequeueReadyBatch({ file, soloSlots: 4, holdFacts: facts(Date.now()) })
        .map((e: Entry) => e.branch)
    q.enqueueBranch({ branch: A, sha: 'a'.repeat(40) }, { file })
    if (running) assert.deepEqual(claim(), [A])
    q.setHold(B, A, '', file)
    q.enqueueBranch({ branch: B, sha: 'b'.repeat(40), resliceOf: A }, { file })
    const untilLanded = q
      .readQueue(file)
      .holds.map((h: { branch: string; untilLanded: string }) => [h.branch, h.untilLanded])
    return { untilLanded, claimed: claim() }
  }
  assert.deepEqual(claims(false), { untilLanded: [], claimed: [B] })
  assert.deepEqual(claims(true), { untilLanded: [[B, A]], claimed: [] })
})

/** A temp queue for re-slices of `base`: `enqueue` declares one, `claim` takes the ready batch, `slices` reads them. */
function resliceRig(t: TestContext) {
  const state = mkdtempSync(join(tmpdir(), 'kovo-reslice-again-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const file = q.queuePath(env)
  const host = { host: hostname(), ssh: 'train', repo: state }
  writeFileSync(join(state, 'merge-train-host.json'), `${JSON.stringify(host)}\n`)
  const slices = () =>
    Object.fromEntries(
      q
        .readQueue(file)
        .entries.map((e: Entry & { slice?: { n: number } }) => [e.branch, [e.state, e.slice?.n]]),
    )
  const [S2, S3] = ['agents/base-r2', 'agents/base-r3']
  const enqueue = (branch: string, digit: string, extra = {}) =>
    q.enqueueBranch({ branch, sha: digit.repeat(40), resliceOf: 'base', ...extra }, { file, env })
  const claim = () => q.dequeueReadyBatch({ file, env, soloSlots: 4, holdFacts: facts(Date.now()) })
  return { file, slices, enqueue, claim, S2, S3 }
}

test('an older re-slice enqueued again keeps its number: the newer queued slice is never retired', t => {
  const { slices, enqueue, claim, S2, S3 } = resliceRig(t)
  enqueue(S2, '2')
  claim() // the train claims S2 alone
  enqueue(S3, '3')
  assert.deepEqual(slices(), { [S2]: ['in_flight', 2], [S3]: ['queued', 3] })
  // The same head at a higher priority, then a follow-up commit: S2 stays slice 2 both times.
  assert.equal(enqueue(S2, '2', { priority: 'high' }).enqueued, false)
  assert.deepEqual(slices(), { [S2]: ['in_flight', 2], [S3]: ['queued', 3] })
  enqueue(S2, '4')
  assert.deepEqual(slices(), { [S2]: ['queued', 2], [S3]: ['queued', 3] })
  // A new slice still counts above, and retires, both.
  enqueue('agents/base-r4', '5')
  assert.deepEqual(slices(), {
    [S2]: ['superseded', 2],
    [S3]: ['superseded', 3],
    'agents/base-r4': ['queued', 4],
  })
})

test('a landed slice enqueued again at its landed head never retires the newer slice', t => {
  const { file, slices, enqueue, claim, S2, S3 } = resliceRig(t)
  enqueue(S2, '2')
  const claims = claim()
  const row = { branch: S2, status: 'MERGED', sha: '2'.repeat(40) }
  q.applyBatchResults(claims, [row], { file, mainSha: '9'.repeat(40) })
  enqueue(S3, '3')
  const before = { [S2]: ['landed', 2], [S3]: ['queued', 3] }
  assert.deepEqual(slices(), before)
  assert.equal(enqueue(S2, '2').enqueued, false)
  assert.deepEqual(slices(), before)
})
