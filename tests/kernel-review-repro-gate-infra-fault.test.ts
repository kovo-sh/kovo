/**
 * QA 9bbe1d4c0 P2 (kernel-review-repro-gate): a HEAD-side repro run that ended with no exit of its own (timeout,
 * spawn failure, signal kill) was folded into `failed` and downgraded a reviewer P0 to a `hardening_advisory` P1. An
 * infrastructure fault is no answer from the repro: the finding keeps its P0 classification (`repro_inconclusive`,
 * blocking). Control: a repro that exits non-zero by itself is its own (non-confirming) answer and is still downgraded.
 * The signal case runs a real repro through the production runner (runProcess) in the node permission sandbox.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { runProcess } from '../scripts/lib/kernel-review-dispatch-process.mts'
import {
  gateRepros,
  type GateRunner,
  type GateRunResult,
} from '../scripts/lib/kernel-review-repro-gate.mts'
import { parseVerdict } from '../scripts/lib/kernel-review-verdict.mts'
import { settleLoopVerdict } from '../scripts/lib/post-merge-review-loop-log.mts'

function gate(t: TestContext, reproScript: string, run: GateRunner) {
  const dir = mkdtempSync(join(tmpdir(), 'repro-gate-infra-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [
        { classification: 'blocking_fp_regression', file: 'oracle.ts', summary: 'FP', reproScript },
      ],
    }),
  })
  assert.ok(parsed)
  // The repo is never read: every HEAD run below settles before the base tree or `git ls-tree`.
  const base = '0'.repeat(40)
  const opts = {
    run,
    worktree: dir,
    base,
    logDir: dir,
    round: 1,
    env: process.env,
    gitTimeoutMs: 1,
  }
  return gateRepros(parsed, opts)
}

const stub =
  (res: GateRunResult): GateRunner =>
  async () =>
    res

const FAULTS: ReadonlyArray<readonly [string, GateRunResult, RegExp]> = [
  ['timeout', { code: 124, output: '', timedOut: true, ended: 'timeout' }, /timed out/],
  [
    'spawn failure',
    { code: 127, output: 'spawn failed: EAGAIN', ended: 'spawn_error' },
    /spawn failed/,
  ],
  ['signal kill', { code: 137, output: '', ended: 'exit' }, /killed by SIG#9/],
]

for (const [name, res, detail] of FAULTS) {
  test(`gateRepros: a HEAD repro ${name} keeps the P0 (repro_inconclusive), never a downgrade`, async t => {
    const { verdict } = await gate(t, 'console.log(1)\n', stub(res))
    const [f] = verdict.findings
    assert.equal(verdict.advisories.length, 0)
    assert.equal(f?.severity, 'P0')
    assert.equal(f?.classification, 'blocking_fp_regression')
    assert.equal(f?.provenance.kind, 'repro_inconclusive')
    assert.match(JSON.stringify(f?.provenance), detail)
    assert.equal(verdict.verdict, 'REJECTED')
    assert.equal(settleLoopVerdict(verdict).kind, 'rejected')
  })
}

test('gateRepros: a real repro killed by a signal (production runner) keeps the P0', async t => {
  const src = "process.kill(process.pid, 'SIGKILL')\n"
  const { verdict } = await gate(t, src, (cmd, args, o) => runProcess(cmd, args, o))
  const [f] = verdict.findings
  assert.equal(f?.severity, 'P0')
  assert.equal(f?.provenance.kind, 'repro_inconclusive')
  assert.match(JSON.stringify(f?.provenance), /killed by/)
})

test('control: a repro that exits non-zero by itself is its own answer and is downgraded', async t => {
  const { verdict } = await gate(t, 'x', stub({ code: 1, output: 'Error: boom', ended: 'exit' }))
  const [f] = verdict.advisories
  assert.equal(verdict.findings.length, 0)
  assert.equal(f?.classification, 'hardening_advisory')
  assert.equal(f?.provenance.kind, 'repro_unverified')
  assert.match(JSON.stringify(f?.provenance), /exited 1: Error: boom/)
})
