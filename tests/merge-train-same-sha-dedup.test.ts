/**
 * Merge train same-SHA dedup (scripts/lib/merge-train-reslice.mts `sameShaVerdict` / `retireSameSha`, wired in
 * merge-train-queue.mjs `enqueueBranch`): enqueueing a commit another branch already carries never runs a second
 * gate. A queued / failed original retires as `superseded by <new>` (its attestations carry over), an in-flight or
 * landed original refuses the new ticket. Real-process case: the actual `merge-train-queue.mjs enqueue` CLI refuses
 * an in-flight SHA and ledgers the refusal for `merge-queue-daemon.mjs --status`.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const q = (await import(pathToFileURL(QUEUE_CLI).href)) as Rec

const sha = (i: number) => i.toString(16).padStart(40, 'd')
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}
const freshQueue = () => join(tmp('kovo-mtq-same-sha-'), 'merge-train-queue.json')
const entries = (file: string) => q.readQueue(file).entries as Rec[]
const ticket = (file: string, branch: string) => entries(file).find(e => e.branch === branch) as Rec
const stateOf = (file: string, branch: string) => {
  const e = ticket(file, branch)
  return `${e.state}/${e.status}`
}

describe('merge-train same-SHA dedup', () => {
  test('a queued original retires when an -r2 enqueues the same sha', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/foo', sha: sha(1) }, { file })
    const r = q.enqueueBranch({ branch: 'agents/foo-r2', sha: sha(1) }, { file })
    assert.equal(r.enqueued, true)
    assert.equal(stateOf(file, 'agents/foo-r2'), 'queued/null')
    assert.equal(stateOf(file, 'agents/foo'), 'superseded/DROPPED')
    assert.equal(ticket(file, 'agents/foo').reason, 'superseded by agents/foo-r2')
    assert.deepEqual(
      entries(file)
        .filter(e => e.state === 'queued')
        .map(e => e.branch),
      ['agents/foo-r2'],
    )
  })

  test('a failed original retires too', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/bar', sha: sha(2) }, { file })
    q.markFailed('agents/bar', sha(2), {
      file,
      status: 'GATE_FAILED',
      reason: 'red',
      mainSha: sha(99),
    })
    q.enqueueBranch({ branch: 'agents/bar-r2', sha: sha(2) }, { file })
    assert.equal(stateOf(file, 'agents/bar'), 'superseded/DROPPED')
    assert.equal(stateOf(file, 'agents/bar-r2'), 'queued/null')
  })

  test('an in-flight original refuses the same-sha enqueue', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/baz', sha: sha(3) }, { file })
    const claimed = q.dequeueReadyBatch({ file, soloSlots: 4 })
    assert.equal(claimed.length, 1)
    const r = q.enqueueBranch({ branch: 'agents/baz-r2', sha: sha(3) }, { file })
    assert.equal(r.enqueued, false)
    assert.equal(r.refused, 'same_sha_in_flight agents/baz')
    assert.equal(ticket(file, 'agents/baz-r2'), undefined)
    assert.equal(ticket(file, 'agents/baz').state, 'in_flight')
  })

  test('a landed sha is refused', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/qux', sha: sha(4) }, { file })
    q.markLanded('agents/qux', sha(4), { file })
    const r = q.enqueueBranch({ branch: 'agents/qux-r2', sha: sha(4) }, { file })
    assert.deepEqual([r.enqueued, r.refused], [false, 'same_sha_landed agents/qux'])
    assert.equal(ticket(file, 'agents/qux-r2'), undefined)
  })

  test('different shas are untouched', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/one', sha: sha(5) }, { file })
    q.enqueueBranch({ branch: 'agents/one-r2', sha: sha(6) }, { file })
    assert.equal(stateOf(file, 'agents/one'), 'queued/null')
    assert.equal(stateOf(file, 'agents/one-r2'), 'queued/null')
  })

  test('same branch re-enqueue keeps the same-head path', () => {
    const file = freshQueue()
    q.enqueueBranch({ branch: 'agents/same', sha: sha(7) }, { file })
    const r = q.enqueueBranch(
      { branch: 'agents/same', sha: sha(7), preflightVerified: true },
      { file },
    )
    assert.equal(r.enqueued, false)
    assert.equal(entries(file).length, 1)
    assert.equal(ticket(file, 'agents/same').preflightVerified, true)
  })

  test('attested facts and holds carry over to the successor', () => {
    const file = freshQueue()
    const review = sha(42)
    q.enqueueBranch(
      {
        branch: 'agents/att',
        sha: sha(8),
        preflightVerified: true,
        opusReviewSha: review,
        lease: ['docs/**'],
        priority: 'high',
      },
      { file },
    )
    q.enqueueBranch({ branch: 'agents/waiter', sha: sha(9) }, { file })
    q.setHold('agents/waiter', 'agents/att', 'after att', file)
    q.setHold('agents/att', 'agents/other', 'after other', file)
    q.enqueueBranch({ branch: 'agents/att-r2', sha: sha(8), priority: 'low' }, { file })
    const r2 = ticket(file, 'agents/att-r2')
    assert.equal(r2.preflightVerified, true)
    assert.equal(r2.opusReviewSha, review)
    assert.deepEqual(r2.lease, { globs: ['docs/**'], allowLedgers: true })
    assert.equal(r2.priority, 'high')
    const holds = (q.readQueue(file).holds ?? []) as Rec[]
    assert.deepEqual(holds.map(h => `${h.branch}->${h.untilLanded}`).sort(), [
      'agents/att-r2->agents/other',
      'agents/waiter->agents/att-r2',
    ])
  })

  test('real process: `merge-train-queue.mjs enqueue` refuses an in-flight sha and ledgers it', () => {
    const state = tmp('kovo-mtq-same-sha-cli-')
    const file = join(state, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/cli', sha: sha(10) }, { file })
    q.dequeueReadyBatch({ file, soloSlots: 4 })
    const stateDir = seedThisHostTrainRecord(state)
    const args = [
      'enqueue',
      '--branch',
      'agents/cli-r2',
      '--sha',
      sha(10),
      '--skip-check',
      '--repo',
      state,
    ]
    const r = spawnSync(process.execPath, [QUEUE_CLI, ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        KOVO_STATE_DIR: stateDir,
        KOVO_GATE_STATE_DIR: stateDir,
        KOVO_POOL_OFF: '1',
      },
    })
    assert.equal(r.status, 1, r.stderr)
    assert.equal(JSON.parse(r.stdout).refused, 'same_sha_in_flight agents/cli')
    assert.match(
      r.stderr,
      /SAME_SHA_REFUSED old=agents\/cli new=agents\/cli-r2 sha=dddddddddddd state=in_flight/,
    )
    const ledger = readFileSync(join(stateDir, 'dispatch-rejections.jsonl'), 'utf8')
    assert.match(ledger, /same_sha_in_flight agents\/cli/)
    assert.equal(ticket(file, 'agents/cli-r2'), undefined)
  })
})
