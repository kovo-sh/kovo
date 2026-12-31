/**
 * Post-merge P0 pmr-b7adf0232950 (G1): a HEAD-side repro run that ended with no exit of its own (timeout, spawn
 * failure, signal kill) is no answer from the repro and therefore no host attestation. The reviewer writes the repro,
 * so a script that hangs or self-signals must never keep an unattested P0 blocking the merge: the finding becomes a
 * non-blocking `hardening_advisory` P1 whose provenance (`repro_inconclusive`) surfaces the fault as its own
 * no-verdict diagnostic, distinct from a repro that answered (`repro_unverified`). The signal case runs a real
 * self-killing repro through the production runner (runProcess) in the node permission sandbox.
 *
 * The base side fails closed the other way: once HEAD attested the finding, a base run without an answer proves nothing
 * about the base, so it never downgrades the P0 (`lost_real_catch` included) to a `pre_existing_monotone` note.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
  ['timeout', { code: 124, output: '', stdout: '', timedOut: true, ended: 'timeout' }, /timed out/],
  [
    'spawn failure',
    { code: 127, output: 'spawn failed: EAGAIN', stdout: '', ended: 'spawn_error' },
    /spawn failed/,
  ],
  ['signal kill', { code: 137, output: '', stdout: '', ended: 'exit' }, /killed by SIG#9/],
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

const crash: GateRunResult = { code: 1, output: 'Error: boom', stdout: '', ended: 'exit' }
/** A run that exited 0 with `stdout` and an empty stderr. */
const printed = (stdout: string): GateRunResult => ({
  code: 0,
  output: stdout,
  stdout,
  ended: 'exit',
})

test('control: a repro that exits non-zero by itself is its own answer and is downgraded', async t => {
  const { verdict } = await gate(t, 'x', stub(crash))
  const [f] = verdict.advisories
  assert.equal(verdict.findings.length, 0)
  assert.equal(f?.classification, 'hardening_advisory')
  assert.equal(f?.provenance.kind, 'repro_unverified')
  assert.match(JSON.stringify(f?.provenance), /exited 1: Error: boom/)
})

test('an unclassified finding and a lost real catch are run like every other P0 claim', async t => {
  const refuted = stub(printed('{"confirmed":false}'))
  const confirmed = stub(printed('{"confirmed":true}'))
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

/** Gate one finding on a real two-commit repo: `oracle.ts` reads `base` at the base commit and `head` at HEAD. */
async function gateWithBase(
  t: TestContext,
  classification: 'lost_real_catch' | 'blocking_fp_regression',
  reproScript: string,
  runnerFor: (repo: string) => GateRunner,
) {
  const dir = mkdtempSync(join(tmpdir(), 'repro-gate-base-fault-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repo, tmp, logDir] = ['repo', 'tmp', 'logs'].map(n => join(dir, n)) as [
    string,
    string,
    string,
  ]
  for (const d of [repo, tmp, logDir]) mkdirSync(d)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
      cwd: repo,
      encoding: 'utf8',
    }).trim()
  git('init', '-q')
  for (const content of ['base', 'head']) {
    writeFileSync(join(repo, 'oracle.ts'), content)
    git('add', 'oracle.ts')
    git('commit', '-q', '--no-verify', '-m', content)
  }
  const parsed = parseVerdict({
    verdictFileText: JSON.stringify({
      verdict: 'REJECTED',
      findings: [{ classification, file: 'oracle.ts', summary: 'claim', reproScript }],
    }),
  })
  assert.ok(parsed)
  return gateRepros(parsed, {
    run: runnerFor(repo),
    worktree: repo,
    base: git('rev-parse', 'HEAD~1'),
    logDir,
    round: 1,
    env: { ...process.env, KOVO_TMPDIR: tmp },
    gitTimeoutMs: 60_000,
  })
}

const answer = (confirmed: boolean): GateRunResult => printed(JSON.stringify({ confirmed }))
const NO_ANSWER_AT_BASE = [
  ...FAULTS,
  ['crash', crash, /exited 1: Error: boom/],
  ['malformed answer', printed('done'), /last stdout line is not/],
] as const

for (const classification of ['lost_real_catch', 'blocking_fp_regression'] as const) {
  const atHead = classification === 'blocking_fp_regression'
  const runner =
    (atBase: GateRunResult) =>
    (repo: string): GateRunner =>
    async (_command, _args, opts) =>
      opts.cwd === repo ? answer(atHead) : atBase

  for (const [name, res, detail] of NO_ANSWER_AT_BASE) {
    test(`gateRepros: ${classification} attested at HEAD stays a blocking P0 on a base ${name}`, async t => {
      const { verdict, runs } = await gateWithBase(t, classification, 'x', runner(res))
      const [f] = verdict.findings
      assert.equal(runs, 2)
      assert.equal(verdict.verdict, 'REJECTED')
      assert.equal(verdict.advisories.length, 0)
      assert.equal(f?.severity, 'P0')
      assert.equal(f?.classification, classification)
      assert.equal(f?.provenance.kind, 'repro_verified')
      assert.match(JSON.stringify(f?.provenance), detail)
    })
  }

  test(`control: ${classification} is pre-existing only when the base gives the same answer as HEAD`, async t => {
    const same = await gateWithBase(t, classification, 'x', runner(answer(atHead)))
    assert.equal(same.verdict.findings.length, 0)
    assert.equal(same.verdict.advisories[0]?.classification, 'pre_existing_monotone')
    assert.equal(same.verdict.advisories[0]?.provenance.kind, 'repro_pre_existing')
    const differs = await gateWithBase(t, classification, 'x', runner(answer(!atHead)))
    assert.equal(differs.verdict.findings[0]?.provenance.kind, 'repro_verified')
    assert.equal(differs.verdict.findings[0]?.classification, classification)
  })
}

test('gateRepros: a real lost-catch repro killed at base (production runner) stays a blocking P0', async t => {
  const src = [
    "import { readFileSync } from 'node:fs'",
    "if (readFileSync(process.argv[2] + '/oracle.ts', 'utf8') === 'base') process.kill(process.pid, 'SIGKILL')",
    'else console.log(JSON.stringify({ confirmed: false }))',
  ].join('\n')
  const { verdict } = await gateWithBase(
    t,
    'lost_real_catch',
    src,
    () => (cmd, args, o) => runProcess(cmd, args, o),
  )
  assert.equal(verdict.verdict, 'REJECTED')
  assert.equal(verdict.findings[0]?.classification, 'lost_real_catch')
  assert.match(JSON.stringify(verdict.findings[0]?.provenance), /HEAD: refuted; .*killed by/)
})
