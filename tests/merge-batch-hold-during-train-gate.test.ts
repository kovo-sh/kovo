/**
 * An operator hold set while a rolling-train batch gates (`merge-train-queue.mjs consume`, the `claims` queue view)
 * keeps its branch off main: `hold` answered `HOLD ...` with exit 0, so the branch must not land.
 *   - one member: nothing lands; two members: the other one lands;
 *   - the held ticket is `queued` again as it was enqueued (no attempt, failure or status), is not claimed while held,
 *     and lands once the hold is released;
 *   - a speculative candidate held while it gates behind its head does not land on its reused verdict;
 *   - a hold the sweep would expire stops nothing.
 * Hermetic: temp git repo and queue file, the real consume process, whose gate command applies the hold.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { queueAgeStart } from '../scripts/lib/merge-train-first-enqueue.mts'
import {
  enqueueBranch,
  readQueue,
  setHold,
  withQueue,
} from '../scripts/lib/merge-train-queue-store.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const LIB = join(import.meta.dirname, '..', 'scripts', 'lib')
const HELD = 'agents/held-a'
const MATE = 'agents/mate-b'
const STARVED_MS = 30_000

/** What the gate command does to HELD: hold it (`claimed`: once it is claimed), or give it a 73 h old hold. */
type Act = 'hold' | 'hold_claimed' | 'expired_hold'

const actSource = (file: string) => `
import { setTimeout as delay } from 'node:timers/promises'
const q = await import(${JSON.stringify(pathToFileURL(join(LIB, 'merge-train-queue-store.mts')).href)})
const file = ${JSON.stringify(file)}, branch = ${JSON.stringify(HELD)}, act = process.argv[2]
const entry = () => q.readQueue(file).entries.find(e => e.branch === branch)
const until = Date.now() + ${STARVED_MS}
while (act === 'hold_claimed' && entry().state !== 'in_flight') {
  if (Date.now() > until) throw new Error('never claimed')
  await delay(20)
}
if (act === 'expired_hold') q.withQueue(file, d => {
  d.holds = [{ branch, untilLanded: 'agents/other', reason: '', at: new Date(Date.now() - 73 * 3600e3).toISOString() }]
})
else if (!(q.readQueue(file).holds ?? []).length) q.setHold(branch, 'agents/other', 'operator hold mid-gate', file)
`

function fixture(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-hold-train-gate-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  mkdirSync(repo)
  seedThisHostTrainRecord(state)
  const file = join(state, 'merge-train-queue.json')
  const act = join(root, 'act.mjs')
  writeFileSync(act, actSource(file))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_NO_OPUS_REVIEW: '1',
    KOVO_SPECULATE_POLL_MS: '20',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  delete env.NODE_TEST_CONTEXT
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'base.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  /** Commit `branch` off main and enqueue it. */
  const enqueue = (branch: string) => {
    git('checkout', '-q', '-b', branch, 'main')
    writeFileSync(join(repo, `${branch.split('/')[1]}.md`), `${branch}\n`)
    git('add', '.')
    git('commit', '-q', '-m', branch)
    git('checkout', '-q', 'main')
    enqueueBranch({ branch, sha: git('rev-parse', branch), nonKernel: true }, { file })
  }
  /** One real consume cycle whose gate runs `gate` (null: it just passes). */
  const consume = (gate: Act | null) => {
    const cmd = gate === null ? 'true' : `'${process.execPath}' '${act}' ${gate}`
    const cli = [join(LIB, 'merge-train-queue.mjs'), 'consume', '--base', 'main', '--no-push']
    const r = spawnSync(process.execPath, [...cli, '--remote-gate', 'off'], {
      cwd: repo,
      env: { ...env, KOVO_MERGE_BATCH_GATE_CMD: cmd },
      encoding: 'utf8',
      timeout: 90_000,
    })
    assert.equal(r.status, 0, r.stderr)
    return { summary: JSON.parse(r.stdout), err: r.stderr }
  }
  const ticket = (branch: string) => readQueue(file).entries.find(e => e.branch === branch)!
  const onMain = (branch: string) =>
    spawnSync('git', ['merge-base', '--is-ancestor', branch, 'main'], { cwd: repo, env }).status ===
    0
  return { file, enqueue, consume, ticket, onMain }
}
type F = ReturnType<typeof fixture>

/** HELD is queued under its hold exactly as `before` had it, bar the row that dates its return. */
function assertBackInQueue(f: F, before: ReturnType<F['ticket']>, err: string) {
  assert.equal(f.onMain(HELD), false, err)
  assert.match(err, /PUBLISH_SKIPPED_DROPPED branch=agents\/held-a .*operator hold issued/)
  const now = f.ticket(HELD)
  const facts = (e: typeof now) => [
    e.state,
    e.status,
    e.reason,
    e.failure,
    e.attempts,
    e.enqueuedAt,
  ]
  assert.deepEqual(facts(now), facts(before), err)
  assert.equal(now.infraFaults, 0)
  assert.equal(now.claimedBy, null)
  assert.equal(queueAgeStart(now), queueAgeStart(before), 'its place in the queue is kept')
  assert.deepEqual(
    now.requeues?.map(r => r.cause.kind),
    ['released'],
  )
  assert.equal(readQueue(f.file).holds?.[0]?.branch, HELD, 'the hold stands')
}

/** Never claimed while held; claimed and landed once released. */
function assertLandsOnceReleased(f: F) {
  assert.equal(f.consume(null).summary.queue.dequeued, 0, 'a held ticket is not claimed')
  setHold(HELD, null, '', f.file)
  const { err } = f.consume(null)
  assert.equal(f.onMain(HELD), true, err)
  assert.deepEqual([f.ticket(HELD).state, f.ticket(HELD).attempts], ['landed', 1])
}

test('one member held while it gates: it does not land, and lands once released', t => {
  const f = fixture(t)
  f.enqueue(HELD)
  const before = f.ticket(HELD)
  const { summary, err } = f.consume('hold')
  assert.equal(summary.landings, 0, err)
  assert.deepEqual(summary.queue.settled.requeued, [HELD])
  assert.deepEqual(summary.queue.settled.failed, [])
  assertBackInQueue(f, before, err)
  assertLandsOnceReleased(f)
})

test('one of two members held while they gate: the other lands, the held one once released', t => {
  const f = fixture(t)
  f.enqueue(HELD)
  f.enqueue(MATE)
  const before = f.ticket(HELD)
  const { summary, err } = f.consume('hold')
  assert.equal(summary.queue.dequeued, 2, 'both were claimed into this cycle')
  assert.match(err, /claimed agents\/held-a@\w+,? ?agents\/mate-b@/, err)
  assert.equal(f.onMain(MATE), true, err)
  assert.equal(f.ticket(MATE).state, 'landed')
  assert.deepEqual(summary.merged, [MATE])
  assertBackInQueue(f, before, err)
  assertLandsOnceReleased(f)
})

test('a speculative candidate held while it gates does not land on its reused verdict', t => {
  const f = fixture(t)
  // One ticket per batch and two waiting: HELD gates stacked on MATE while MATE gates.
  withQueue(f.file, q => void (q.batchBand = { min: 1, max: 1 }))
  for (const branch of [MATE, HELD, 'agents/next-c']) f.enqueue(branch)
  const before = f.ticket(HELD)
  const { err } = f.consume('hold_claimed')
  assert.equal(f.onMain(MATE), true, err)
  assert.match(err, /SPECULATIVE_REUSE /)
  assertBackInQueue(f, before, err)
})

test('a hold the sweep would expire does not stop the landing', t => {
  const f = fixture(t)
  f.enqueue(HELD)
  const { err } = f.consume('expired_hold')
  assert.equal(f.onMain(HELD), true, err)
  assert.equal(f.ticket(HELD).state, 'landed')
})
