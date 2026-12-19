/**
 * Same-head refusal judges timing evidence per SHARD, not per failing line (scripts/lib/merge-train-head-refusal.mts):
 * a failure on a CPU-starved shard (any wall-cap / case timeout in its section) is a timing flake whatever its own
 * message says, a plain assertion failure on a clean shard is deterministic, and a file no shard section names is
 * never refused. The real enqueue CLI admits the starved-shard head.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { sameHeadRefusal, type HeadRefusalIo } from '../scripts/lib/merge-train-head-refusal.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE_CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
type Entry = Record<string, unknown>
const { enqueueBranch, withQueue } = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Entry, o: { file: string; env: Record<string, string | undefined> }): Entry
  withQueue(file: string, mutate: (q: { entries: Entry[] }) => void): void
}

const HEAD = 'a'.repeat(40)
const MAIN_SHA = 'b'.repeat(40)
const PREAMBLE = 'worker-gate: FAILED_PHASES=fast behavioral suites\n'
const STARVED_SHARD =
  '\n==== shard 1/2 @ node-a (exit 1)\n' +
  '[sharded-gate] shard 1/2: head=40 batches=1,3 deliver_ms=-\n' +
  '  TIMEOUT (>55s) tests/slow-unrelated.test.ts\n' +
  '  FAIL tests/spawns-bash.test.ts (1 unlisted / 3 cases, 30012ms) — spawnSync bash ETIMEDOUT\n' +
  '  FAIL tests/nested-cases.test.ts (1 unlisted / 6 cases, 9001ms) — test did not finish before its parent\n'
const CLEAN_SHARD =
  '\n==== shard 2/2 @ node-b (exit 1)\n' +
  '[sharded-gate] shard 2/2: head=40 batches=2 deliver_ms=-\n' +
  '  FAIL tests/ratchet.test.ts (1 unlisted / 4 cases, 812ms) — AssertionError: expected 3, got 4\n'
const io = (log: string): HeadRefusalIo => ({ readLog: () => log, mainTouched: () => false })
const ticket = {
  branch: 'agents/x',
  sha: HEAD,
  state: 'failed',
  failure: { sha: HEAD, logPath: '/gate.log', failedMainSha: MAIN_SHA },
}
const refused = (log: string) => {
  const r = sameHeadRefusal(ticket, HEAD, io(log))
  return r.kind === 'refused' ? r.tests : []
}

describe('same-head refusal reads timing evidence per shard', () => {
  test('a starved shard admits every failure in it, even without a timing token on the failing line', () => {
    assert.deepEqual(refused(PREAMBLE + STARVED_SHARD), [])
  })

  test('a clean shard with a plain assertion failure refuses', () => {
    assert.deepEqual(refused(PREAMBLE + CLEAN_SHARD), ['tests/ratchet.test.ts'])
    // Only the clean shard's failure: the starved sibling's failures stay timing flakes.
    assert.deepEqual(refused(PREAMBLE + STARVED_SHARD + CLEAN_SHARD), ['tests/ratchet.test.ts'])
  })

  test('a failing file no shard section names is not refused', () => {
    const preambleOnly =
      PREAMBLE + '  FAIL tests/orphan.test.ts (1 unlisted / 2 cases, 50ms) — AssertionError\n'
    assert.deepEqual(refused(preambleOnly + STARVED_SHARD.replace(/^ {2}FAIL .*\n/gm, '')), [])
  })

  test('a file that failed again on a starved cross-host retry is a timing flake', () => {
    const retry =
      '\n==== shard 2/2 @ node-a (exit 1, cross-host retry of node-b)\n' +
      '  TIMEOUT (>55s) tests/other.test.ts\n' +
      '  FAIL tests/ratchet.test.ts (1 unlisted / 4 cases, 812ms) — AssertionError\n'
    assert.deepEqual(refused(PREAMBLE + CLEAN_SHARD + retry), [])
  })

  test('the real enqueue CLI admits an unchanged head whose only failures ran on a starved shard', t => {
    const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-head-starved-')))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const env = {
      ...process.env,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_STATE_DIR: seedThisHostTrainRecord(stateDir),
    }
    const file = join(stateDir, 'merge-train-queue.json')
    const branch = 'agents/starved'
    const logPath = join(stateDir, 'gate.log')
    writeFileSync(logPath, PREAMBLE + STARVED_SHARD)
    enqueueBranch({ branch, sha: HEAD }, { file, env })
    withQueue(file, q => {
      const failure = { branch, sha: HEAD, failedMainSha: MAIN_SHA, status: 'GATE_FAILED', logPath }
      Object.assign(
        q.entries.find(x => x.branch === branch)!,
        {
          state: 'failed',
          status: 'GATE_FAILED',
          logPath,
          failedMainSha: MAIN_SHA,
          failure,
        },
      )
    })
    const r = spawnSync(
      process.execPath,
      [QUEUE_CLI, 'enqueue', '--branch', branch, '--sha', HEAD, '--skip-check'],
      { cwd: stateDir, encoding: 'utf8', env, timeout: 60_000 },
    )
    assert.doesNotMatch(r.stderr, /ENQUEUE_REFUSED_SAME_HEAD/)
  })
})
