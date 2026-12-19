/**
 * Re-enqueue refail check (scripts/lib/pre-enqueue-refail.mts): a branch re-enqueued at a NEW head after a GATE_FAILED
 * verdict first re-runs that gate's failing test files (the failure record's `failedTests`, recorded at settle time
 * off the gate log). A still-failing file refuses the enqueue and ledgers it for `--status`; a now-passing one admits.
 * Real queue settlement + real-process `merge-train-queue.mjs enqueue` runs (refused / admitted) over tiny repos.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  ENQUEUE_REFUSED_REFAIL,
  gateLogFailedTests,
  preEnqueueRefail,
  refailPlan,
  type RefailCheckResult,
} from '../scripts/lib/pre-enqueue-refail.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'
import { FAILING_TEST, PASSING_TEST, preEnqueueRepo } from './helpers/pre-enqueue-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const QUEUE_CLI = fileURLToPath(new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url))
type Entry = Record<string, any>
const q = (await import(pathToFileURL(QUEUE_CLI).href)) as {
  enqueueBranch(t: Entry, o: { file: string; env: Record<string, string | undefined> }): Entry
  dequeueReadyBatch(o: { file: string }): Entry[]
  applyBatchResults(c: Entry[], r: Entry[], o: { file: string; mainSha: string }): Entry
  readQueue(file: string): { entries: Entry[] }
  withQueue(file: string, mutate: (q: { entries: Entry[] }) => void): void
}

const OLD = '1'.repeat(40)
const NEW = '2'.repeat(40)
const MAIN = '3'.repeat(40)
const GATE_LOG =
  'worker-gate: FAILED_PHASES=fast behavioral suites\n' +
  'Failing test files (unlisted failures):\n' +
  '  FAIL tests/check-dead-flags-pruned.test.ts (1 unlisted / 4 cases, 812ms) — assertion\n' +
  'FLAKE_RETRY_FAIL: tests/check-no-brittle-test-timeouts.test.ts — failed again in isolation (hard FAIL)\n' +
  'GATE_FILE_MS {"tests/passing.test.ts":12}\n'
const DEAD = 'tests/check-dead-flags-pruned.test.ts'
const BRITTLE = 'tests/check-no-brittle-test-timeouts.test.ts'

function stateDir(t: TestContext): { dir: string; env: Record<string, string | undefined> } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-refail-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const env = {
    ...process.env,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_STATE_DIR: seedThisHostTrainRecord(dir),
  }
  return { dir, env }
}

const failedTicket = (failedTests: unknown) => ({
  state: 'failed',
  failure: { status: 'GATE_FAILED', sha: OLD, failedMainSha: MAIN, logPath: '/x.log', failedTests },
})

/**
 * A tiny repo whose `agents/refail` head failed its last gate on `tests/r.test.ts` (a GATE_FAILED ticket naming it),
 * plus an async real-process `merge-train-queue.mjs enqueue` of that branch. The CLI runs under a case-owned
 * `hermeticHostEnv`: its nested fast-test runner otherwise queues on the host test-slot pool the parent gate runner
 * fills (and shares its scratch worktrees and tsc memo), timing the case out under load.
 */
function cliFixture(t: TestContext) {
  const fx = preEnqueueRepo()
  t.after(() => fx.dispose())
  const state = seedThisHostTrainRecord(join(fx.root, 'host', 'state'))
  const env = hermeticHostEnv(join(fx.root, 'host'), {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_POOL_OFF: '1',
    KOVO_NO_FLAKE_RETRY: '1',
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_PRE_ENQUEUE_STATIC_CHECKS: '0',
  })
  fx.git('checkout', '-qb', 'agents/refail')
  const failedHead = fx.commit({ 'tests/r.test.ts': FAILING_TEST, 'docs/a.md': 'a\n' })
  fx.git('checkout', '-q', 'main')
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch: 'agents/refail', sha: failedHead }, { file, env })
  q.withQueue(file, ({ entries }) => {
    const failure = {
      branch: 'agents/refail',
      sha: failedHead,
      failedMainSha: null,
      status: 'GATE_FAILED',
    }
    Object.assign(entries[0]!, {
      state: 'failed',
      status: 'GATE_FAILED',
      failure: { ...failure, logPath: null, summary: 'red', failedTests: ['tests/r.test.ts'] },
    })
  })
  const onBranch = (files: Record<string, string>) => {
    fx.git('checkout', '-q', 'agents/refail')
    fx.commit(files)
    fx.git('checkout', '-q', 'main')
  }
  // The case's own budget (`--test-timeout`) is the only clock for this CPU-bound real-process chain.
  const args = [QUEUE_CLI, 'enqueue', '--repo', fx.repo, '--branch', 'agents/refail']
  const enqueue = () =>
    spawnAsync(t, process.execPath, args, { cwd: fx.repo, env, signal: t.signal })
  // The enqueue autofix may commit a formatting fix first: the checked head is the branch tip.
  const tip = () => fx.git('rev-parse', 'refs/heads/agents/refail')
  return { state, file, failedHead, onBranch, enqueue, tip }
}

describe('re-enqueue refail check', () => {
  test('the gate log names FAIL and FLAKE_RETRY_FAIL files; settling GATE_FAILED records them', t => {
    const { dir, env } = stateDir(t)
    const logPath = join(dir, 'gate.log')
    writeFileSync(logPath, GATE_LOG)
    assert.deepEqual(gateLogFailedTests(logPath, []), [DEAD, BRITTLE])
    assert.deepEqual(gateLogFailedTests(null, []), [])
    const file = join(dir, 'merge-train-queue.json')
    q.enqueueBranch({ branch: 'agents/x', sha: OLD }, { file, env })
    const claimed = q.dequeueReadyBatch({ file })
    const row = { branch: 'agents/x', status: 'GATE_FAILED', note: 'red', logPath }
    q.applyBatchResults(claimed, [row], { file, mainSha: MAIN })
    const e = q.readQueue(file).entries[0]!
    assert.equal(e.state, 'failed')
    assert.deepEqual(e.failure.failedTests, [DEAD, BRITTLE])
  })

  test('tests settleFail classed red on main never enter the refail set; a branch-own failure still does', t => {
    const { dir, env } = stateDir(t)
    const logPath = join(dir, 'gate.log')
    writeFileSync(logPath, GATE_LOG)
    assert.deepEqual(gateLogFailedTests(logPath, [DEAD]), [BRITTLE])
    const file = join(dir, 'merge-train-queue.json')
    const settle = (branch: string, baseRedTests: unknown) => {
      q.enqueueBranch({ branch, sha: OLD }, { file, env })
      const claimed = q.dequeueReadyBatch({ file })
      const row = { branch, status: 'GATE_FAILED', note: 'red', logPath, baseRedTests }
      q.applyBatchResults(claimed, [row], { file, mainSha: MAIN })
      const e = q.readQueue(file).entries.find(x => x.branch === branch)!
      return Object.assign(e, { state: String(e.state) }) as Entry & { state: string }
    }
    // Only base-red failures: nothing to re-run, the new head is not refused for main's own red.
    const onlyBaseRed = settle('agents/base-red', [DEAD, BRITTLE])
    assert.deepEqual(onlyBaseRed.failure.failedTests, [])
    assert.deepEqual(refailPlan(onlyBaseRed, NEW), { kind: 'none' })
    // A failure of its own beside a base-red one: that file alone is re-run (fail closed).
    const own = settle('agents/own-fail', [DEAD])
    assert.deepEqual(own.failure.failedTests, [BRITTLE])
    assert.deepEqual(refailPlan(own, NEW), { kind: 'rerun', failedSha: OLD, tests: [BRITTLE] })
    // No classification on the row (absent / malformed): every failing file stays (fail closed).
    assert.deepEqual(settle('agents/unclassified', 'oops').failure.failedTests, [DEAD, BRITTLE])
  })

  test('only a new head over a GATE_FAILED record naming files is re-run', () => {
    assert.deepEqual(refailPlan(failedTicket([DEAD]), NEW), {
      kind: 'rerun',
      failedSha: OLD,
      tests: [DEAD],
    })
    assert.equal(refailPlan(failedTicket([DEAD]), OLD).kind, 'none', 'same head: same-head refusal')
    assert.equal(refailPlan(failedTicket([]), NEW).kind, 'none')
    assert.equal(refailPlan(failedTicket(undefined), NEW).kind, 'none', 'pre-field record')
    assert.equal(refailPlan({ ...failedTicket([DEAD]), state: 'landed' }, NEW).kind, 'none')
    const conflict = {
      state: 'queued',
      failure: { status: 'CONFLICT_DEFERRED', sha: OLD, failedTests: [DEAD] },
    }
    assert.equal(refailPlan(conflict, NEW).kind, 'none')
    assert.equal(refailPlan(null, NEW).kind, 'none')
  })

  test('a still-failing test refuses and ledgers; a now-passing one admits; absent files are dropped', t => {
    const { dir, env } = stateDir(t)
    const lines: string[] = []
    const runs: (readonly string[])[] = []
    const deps = (verdict: RefailCheckResult) => ({
      exists: (f: string) => f !== BRITTLE,
      runCheck: (tests: readonly string[]) => (runs.push(tests), verdict),
      describe: (r: RefailCheckResult) => `ok=${r.ok ? 1 : 0}`,
      say: (l: string) => lines.push(l),
      env,
    })
    const input = {
      branch: 'agents/x',
      sha: NEW,
      stream: 'x',
      ticket: failedTicket([DEAD, BRITTLE]),
    }
    const fail = { ok: false, reason: 'fast-test', failedFiles: [DEAD] } as const
    const refused = preEnqueueRefail(input, deps(fail))
    assert.ok(refused, lines.join('\n'))
    assert.match(
      refused.line,
      new RegExp(`^${ENQUEUE_REFUSED_REFAIL} branch=agents/x .*tests=${DEAD}`),
    )
    assert.deepEqual(runs, [[DEAD]], 'only present files re-run')
    assert.ok(
      lines.some(l => l.includes(`dropped_absent=${BRITTLE}`)),
      lines.join('\n'),
    )
    const ledger = readFileSync(join(dir, 'dispatch-rejections.jsonl'), 'utf8').trim().split('\n')
    const rec = JSON.parse(ledger.at(-1)!)
    assert.deepEqual(
      [rec.reason, rec.branch, rec.sha, rec.tests],
      [ENQUEUE_REFUSED_REFAIL, 'agents/x', NEW, [DEAD]],
    )

    assert.equal(preEnqueueRefail(input, deps({ ok: true })), null, 'now passes: admitted')
    const deferred = { ok: true, skipped: 'deferred:setup' } as const
    assert.equal(preEnqueueRefail(input, deps(deferred)), null, 'inconclusive: the gate decides')
    const allGone = { ...deps(fail), exists: () => false }
    const before = runs.length
    assert.equal(preEnqueueRefail(input, allGone), null)
    assert.equal(runs.length, before, 'no present file: nothing to run')
  })

  // Two independent real-process enqueues (a refused head writes no ticket, so neither run feeds the other): each case
  // owns its fixture and they run concurrently, so no case stacks two full pre-enqueue pipelines back to back.
  describe('the real enqueue CLI over a GATE_FAILED ticket', { concurrency: true }, () => {
    test('refuses a new head still failing its last gate test and ledgers the refusal', async t => {
      const fx = cliFixture(t)
      fx.onBranch({ 'docs/b.md': 'unrelated\n' })
      const refused = await fx.enqueue()
      assert.equal(refused.status, 1, refused.stderr)
      assert.match(
        refused.stderr,
        new RegExp(`${ENQUEUE_REFUSED_REFAIL} branch=agents/refail sha=${fx.tip().slice(0, 12)}`),
      )
      assert.equal(
        q.readQueue(fx.file).entries[0]!.sha,
        fx.failedHead,
        'no ticket written for the refused head',
      )
      assert.ok(
        existsSync(join(fx.state, 'dispatch-rejections.jsonl')),
        'refusal ledgered for --status',
      )
    })

    test('admits a new head once that test passes', async t => {
      const fx = cliFixture(t)
      fx.onBranch({ 'tests/r.test.ts': PASSING_TEST })
      const admitted = await fx.enqueue()
      assert.equal(admitted.status, 0, admitted.stderr)
      assert.match(admitted.stderr, /PRE_ENQUEUE_REFAIL .*ok=1/)
      assert.equal(JSON.parse(admitted.stdout).sha, fx.tip())
    })
  })
})
