/**
 * `unrelated_gate_flake` needs flake evidence: a `TEST_TIMEOUT` / `OPEN_HANDLE_HANG` line, or `FLAKY_PASS`
 * (the isolated retry passed). `FLAKE_RETRY_FAIL` (failed again in isolation) and `TEST_FAIL` are hard,
 * deterministic fails: they keep the normal repair path even when the branch never touched the failing test
 * file (repo-wide guard tests fail on branches that never touch them). Gate lines come from the real
 * producers: `formatFlakeRetrySummary` and a real `fast-test-hang-classifier.mts` process (<5s).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { unrelatedGateFlakeVerdict } from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'
// @ts-expect-error The fast-test runner is a JavaScript CLI module.
import { formatFlakeRetrySummary } from '../scripts/run-fast-tests.mjs'
// @ts-expect-error The dispatch DAG is a JavaScript module.
import { runAutoRepair } from '../scripts/lib/kovo-dispatch-dag.mjs'
// @ts-expect-error The dispatch results module is JavaScript.
import { classifyMergeResult } from '../scripts/lib/kovo-dispatch-results.mjs'

const REPO = join(import.meta.dirname, '..')
const GUARD = 'tests/merge-infra-verdict-guard.test.ts'
const FAST_PHASE = 'fast behavioral suites + quarantine/orphan gate'
const BASE = { repairable: true, reason: 'fast-test' }
const untouched = () => ({ kind: 'known' as const, files: ['scripts/lib/unrelated.mts'] })

const retryLines = (flaky: string[], failedAgain: string[]): string[] =>
  formatFlakeRetrySummary({
    concurrency: 4,
    flaky: flaky.map(file => ({ file, reason: 'boom' })),
    failedAgain: failedAgain.map(file => ({ file })),
  })
const gateLog = (failing: string[], verdictLines: string[]): string =>
  [
    `  FAIL       61.0s  ${FAST_PHASE}`,
    `worker-gate: FAILED_PHASES=${FAST_PHASE}`,
    ...failing.map(f => `FAIL ${f}`),
    ...verdictLines,
  ].join('\n')

describe('hard fail in isolation is not flake evidence', () => {
  it('FLAKE_RETRY_FAIL on an untouched repo-wide guard keeps the normal fast-test repair', () => {
    const log = gateLog([GUARD], retryLines([], [GUARD]))
    assert.match(log, /FLAKE_RETRY_FAIL: tests\/merge-infra-verdict-guard\.test\.ts .*hard FAIL/)
    assert.equal(unrelatedGateFlakeVerdict(log, BASE, untouched), null)
    const merge = { exit: 1, line: 'merge-stream: GATE_FAILED — gate exited 1', summary: log }
    assert.equal(
      classifyMergeResult(merge, { touchesKernel: false }, untouched).reason,
      'fast-test',
    )
  })

  it('a file with both a timeout and a hard-fail line stays a hard fail', () => {
    const log = gateLog([GUARD], [`TEST_TIMEOUT ${GUARD}: killed`, ...retryLines([], [GUARD])])
    assert.equal(unrelatedGateFlakeVerdict(log, BASE, untouched), null)
  })

  it('one hard-failed file among timed-out files blocks the flake verdict', () => {
    const other = 'tests/slow-other.test.ts'
    const log = gateLog(
      [GUARD, other],
      [`TEST_TIMEOUT ${other}: killed`, ...retryLines([], [GUARD])],
    )
    assert.equal(unrelatedGateFlakeVerdict(log, BASE, untouched), null)
  })

  it('FLAKY_PASS (isolated retry passed) is flake evidence', () => {
    const log = gateLog([GUARD], retryLines([GUARD], []))
    assert.deepEqual(unrelatedGateFlakeVerdict(log, BASE, untouched), {
      repairable: false,
      reason: 'unrelated_gate_flake',
      files: [GUARD],
    })
  })

  it('runAutoRepair redispatches a repair worker for the hard fail and never re-merges', async () => {
    const summary = gateLog([GUARD], retryLines([], [GUARD]))
    const bounce = {
      exit: 1,
      detail: 'merge-failed',
      merge: { exit: 1, line: 'merge-stream: GATE_FAILED', summary },
    }
    const said: string[] = []
    let redispatch = 0
    await runAutoRepair(
      { stream: 's', branch: 'agents/s', ...bounce },
      {
        attempts: 1,
        mainRedLocked: () => false,
        branchFiles: untouched,
        say: (l: string) => said.push(l),
        rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
        remerge: async () => assert.fail('a hard fail must not be re-merged as a flake'),
        redispatch: async () => (redispatch++, bounce),
        reformat: async () => assert.fail('no format repair expected'),
      },
    )
    assert.equal(redispatch, 1)
    assert.ok(!said.some(l => l.includes('AUTO_REPAIR_REMERGE_FLAKE')), said.join('\n'))
    assert.ok(
      said.includes('[kovo-dispatch] AUTO_REPAIR job=s attempt=1/1 reason=fast-test'),
      said.join('\n'),
    )
  })
})

describe('real scoped-runner verdict lines', () => {
  it('TEST_TIMEOUT supports the flake verdict; TEST_FAIL does not', t => {
    const dir = mkdtempSync(join(tmpdir(), 'unrelated-flake-hard-fail-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    mkdirSync(join(dir, 'tests'))
    const hang = 'tests/hangs.test.mjs'
    const red = 'tests/red.test.mjs'
    writeFileSync(
      join(dir, hang),
      "import test from 'node:test'\ntest('hang', () => new Promise(() => setInterval(() => {}, 1000)))\n",
    )
    writeFileSync(
      join(dir, red),
      "import test from 'node:test'\ntest('red', () => { throw new Error('x') })\n",
    )
    const r = spawnSync(
      process.execPath,
      [
        join(REPO, 'scripts/lib/fast-test-hang-classifier.mts'),
        '--file-timeout-sec',
        '1',
        '--concurrency',
        '2',
        hang,
        red,
      ],
      { cwd: dir, encoding: 'utf8', timeout: 20_000 },
    )
    assert.ifError(r.error)
    assert.equal(r.status, 1, r.stderr)
    const timeout = r.stdout.split('\n').find(l => l.startsWith(`TEST_TIMEOUT ${hang}:`))
    const fail = r.stdout.split('\n').find(l => l.startsWith(`TEST_FAIL ${red}:`))
    assert.ok(timeout && fail, r.stdout)
    assert.deepEqual(unrelatedGateFlakeVerdict(gateLog([hang], [timeout]), BASE, untouched), {
      repairable: false,
      reason: 'unrelated_gate_flake',
      files: [hang],
    })
    assert.equal(unrelatedGateFlakeVerdict(gateLog([red], [fail]), BASE, untouched), null)
    assert.equal(
      unrelatedGateFlakeVerdict(gateLog([hang, red], [timeout, fail]), BASE, untouched),
      null,
    )
  })
})
