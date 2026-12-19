/**
 * Same-head enqueue refusal reads only the enqueued head's OWN gate verdict (scripts/lib/merge-train-head-refusal.mts):
 * a repair head re-enqueued over an earlier head's GATE_FAILED record (merge-train-batch-size.mts `earlierGateFailure`)
 * and then failed without a verdict of its own (reclaim exhausted) is never refused on the earlier head's log.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  MAIN_MOVED_REARM,
  rearmRefusal,
  sameHeadRefusal,
  type HeadRefusalIo,
} from '../scripts/lib/merge-train-head-refusal.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE_CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
type Entry = Record<string, unknown>
const { enqueueBranch, withQueue } = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Entry, o: { file: string; env: Record<string, string | undefined> }): Entry
  withQueue(file: string, mutate: (q: { entries: Entry[] }) => void): void
}

const HEAD_A = '1'.repeat(40)
const HEAD_B = '2'.repeat(40)
const MAIN_SHA = '3'.repeat(40)
const DETERMINISTIC_LOG =
  'worker-gate: FAILED_PHASES=fast behavioral suites\n' +
  '  FAIL tests/coaching-prose-ratchet.test.ts (1 unlisted / 4 cases, 812ms) — ratchet — new coaching prose\n'
const io: HeadRefusalIo = { readLog: () => DETERMINISTIC_LOG, mainTouched: () => false }

describe('same-head refusal reads only the head-owned verdict', () => {
  test("another head's failure record, or none, admits; the head's own record refuses", () => {
    const base = { branch: 'agents/x', sha: HEAD_B, state: 'failed' }
    const earlier = { sha: HEAD_A, logPath: '/a.log', failedMainSha: MAIN_SHA }
    assert.equal(sameHeadRefusal({ ...base, failure: earlier }, HEAD_B, io).kind, 'admitted')
    assert.equal(sameHeadRefusal({ ...base, failure: null }, HEAD_B, io).kind, 'admitted')
    const unstamped = { logPath: '/a.log', failedMainSha: MAIN_SHA }
    assert.equal(sameHeadRefusal({ ...base, failure: unstamped }, HEAD_B, io).kind, 'admitted')
    const own = { ...earlier, sha: HEAD_B }
    assert.equal(sameHeadRefusal({ ...base, failure: own }, HEAD_B, io).kind, 'refused')
  })

  test('the real enqueue CLI admits a reclaim-exhausted repair head carrying its earlier head failure', t => {
    const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-head-own-verdict-')))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const env = {
      ...process.env,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
    }
    const file = join(stateDir, 'merge-train-queue.json')
    const branch = 'agents/repair'
    const logA = join(stateDir, 'head-a.log')
    writeFileSync(logA, DETERMINISTIC_LOG)
    enqueueBranch({ branch, sha: HEAD_A }, { file, env })
    // Head A's gate verdict: GATE_FAILED on a deterministic test.
    withQueue(file, q => {
      const e = q.entries.find(x => x.branch === branch)!
      const failure = {
        branch,
        sha: HEAD_A,
        failedMainSha: MAIN_SHA,
        status: 'GATE_FAILED',
        logPath: logA,
      }
      Object.assign(e, {
        state: 'failed',
        status: 'GATE_FAILED',
        logPath: logA,
        failedMainSha: MAIN_SHA,
        failure,
      })
    })
    // Repair head B is enqueued (keeps A's record), then its claim is reclaim-exhausted: no verdict of B's own.
    enqueueBranch({ branch, sha: HEAD_B }, { file, env })
    withQueue(file, q => {
      const e = q.entries.find(x => x.branch === branch)!
      assert.equal((e.failure as { sha?: string } | null)?.sha, HEAD_A)
      Object.assign(e, { state: 'failed', status: 'UNRESOLVED', failedMainSha: null })
    })
    const r = spawnSync(
      process.execPath,
      [QUEUE_CLI, 'enqueue', '--branch', branch, '--sha', HEAD_B, '--skip-check'],
      { cwd: stateDir, encoding: 'utf8', env, timeout: 10_000 },
    )
    assert.doesNotMatch(r.stderr, /ENQUEUE_REFUSED_SAME_HEAD/)
    assert.equal(r.status, 0, r.stderr)
  })

  test('an unchanged head enqueueBranch would not re-arm is refused up front, never a silent no-op', () => {
    const t0 = { branch: 'agents/x', sha: HEAD_A, flakeRearmSha: null }
    const MAIN_2 = '4'.repeat(40)
    const failedHere = { ...t0, state: 'failed', failedMainSha: MAIN_SHA }
    assert.equal(rearmRefusal(failedHere, HEAD_A, MAIN_SHA, MAIN_MOVED_REARM).kind, 'refused')
    assert.equal(
      rearmRefusal(failedHere, HEAD_A, MAIN_2, MAIN_MOVED_REARM).kind,
      'admitted',
      'main moved: re-arms',
    )
    assert.equal(
      rearmRefusal(failedHere, HEAD_B, MAIN_SHA, MAIN_MOVED_REARM).kind,
      'admitted',
      'a new head',
    )
    assert.equal(
      rearmRefusal(failedHere, HEAD_A, '', MAIN_MOVED_REARM).kind,
      'admitted',
      'unknown main',
    )
    const unanchored = { ...failedHere, failedMainSha: null }
    assert.equal(
      rearmRefusal(unanchored, HEAD_A, MAIN_SHA, MAIN_MOVED_REARM).kind,
      'admitted',
      'enqueueBranch anchors it',
    )
    for (const state of ['superseded', 'dropped']) {
      const r = rearmRefusal(
        { ...t0, state, failedMainSha: null },
        HEAD_A,
        MAIN_2,
        MAIN_MOVED_REARM,
      )
      assert.ok(r.kind === 'refused' && r.line.includes(`state=${state}`), state)
    }
    for (const state of ['queued', 'in_flight', 'landed'])
      assert.equal(
        rearmRefusal({ ...t0, state, failedMainSha: null }, HEAD_A, MAIN_2, MAIN_MOVED_REARM).kind,
        'admitted',
      )
  })

  test('the real enqueue CLI refuses a dropped head with exit 1 before the pre-enqueue check', t => {
    const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-head-rearm-')))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const env = {
      ...process.env,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
    }
    const file = join(stateDir, 'merge-train-queue.json')
    const branch = 'agents/dropped'
    enqueueBranch({ branch, sha: HEAD_A }, { file, env })
    withQueue(file, q => {
      Object.assign(
        q.entries.find(x => x.branch === branch)!,
        { state: 'superseded' },
      )
    })
    // No --skip-check: a refusal that ran the pre-enqueue check first would fail on this non-repo dir instead.
    const r = spawnSync(
      process.execPath,
      [QUEUE_CLI, 'enqueue', '--branch', branch, '--sha', HEAD_A],
      {
        cwd: stateDir,
        encoding: 'utf8',
        env,
        timeout: 30_000,
      },
    )
    assert.match(r.stderr, /ENQUEUE_REFUSED_NOT_REARMED branch=agents\/dropped .*state=superseded/)
    assert.equal(r.status, 1, r.stderr)
  })
})
