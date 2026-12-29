/**
 * Post-merge P0 pmr-b7adf0232950 (G1): a HEAD-side repro run that ended with no exit of its own (timeout, spawn
 * failure, signal kill) is no answer from the repro and therefore no host attestation. The reviewer writes the repro,
 * so a script that hangs or self-signals must never keep an unattested P0 blocking the merge: the finding becomes a
 * non-blocking `hardening_advisory` P1 whose provenance (`repro_inconclusive`) surfaces the fault as its own
 * no-verdict diagnostic, distinct from a repro that answered (`repro_unverified`). The signal case runs a real
 * self-killing repro through the production runner (runProcess) in the node permission sandbox.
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

function gate(
  t: TestContext,
  reproScript: string,
  run: GateRunner,
  classification: string | null = 'blocking_fp_regression',
) {
  const dir = mkdtempSync(join(tmpdir(), 'repro-gate-infra-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [{ classification, file: 'oracle.ts', summary: 'FP', reproScript }],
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
  test(`gateRepros: a HEAD repro ${name} is unattested, so never a blocking P0 (repro_inconclusive P1)`, async t => {
    const { verdict } = await gate(t, 'console.log(1)\n', stub(res))
    const [f] = verdict.advisories
    assert.equal(verdict.findings.length, 0)
    assert.equal(f?.severity, 'P1')
    assert.equal(f?.classification, 'hardening_advisory')
    assert.equal(f?.provenance.kind, 'repro_inconclusive')
    assert.match(JSON.stringify(f?.provenance), detail)
    assert.notEqual(verdict.verdict, 'REJECTED')
    assert.notEqual(settleLoopVerdict(verdict).kind, 'rejected')
  })
}

test('gateRepros: a real self-killing repro (production runner) cannot keep a blocking P0', async t => {
  const src = "process.kill(process.pid, 'SIGKILL')\n"
  const { verdict } = await gate(t, src, (cmd, args, o) => runProcess(cmd, args, o))
  const [f] = verdict.advisories
  assert.equal(verdict.findings.length, 0)
  assert.equal(f?.severity, 'P1')
  assert.notEqual(verdict.verdict, 'REJECTED')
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

test('an unclassified finding and a lost real catch are run like every other P0 claim', async t => {
  const refuted = stub({ code: 0, output: '{"confirmed":false}', ended: 'exit' })
  const confirmed = stub({ code: 0, output: '{"confirmed":true}', ended: 'exit' })
  // Unclassified: nothing confirms at HEAD, so it is a note.
  const untyped = await gate(t, 'x', refuted, null)
  assert.equal(untyped.verdict.findings.length, 0)
  assert.equal(untyped.verdict.advisories[0]?.provenance.kind, 'repro_unverified')
  // A lost catch that HEAD still confirms was not lost.
  const kept = await gate(t, 'x', confirmed, 'lost_real_catch')
  assert.equal(kept.verdict.findings.length, 0)
  assert.equal(kept.verdict.advisories[0]?.provenance.kind, 'repro_unverified')
  assert.equal(kept.runs, 1)
})
