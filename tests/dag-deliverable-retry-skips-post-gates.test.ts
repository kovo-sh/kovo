/**
 * Guard (was proof 558fcd95b, gate-bypass): a DAG deliverable-infra-fault retry never lands a tip whose
 * post-deliverable job-done gates never ran.
 *
 * Half 1 drives the real runJobDone on an auto-merge `sniperVerify` + `proveFlip` implement job whose host deliverable
 * gate faults (no verdict): the warm-farm sniper check and the Proof-GT enqueue gates (Prove-a-Flip / No-Cutover-
 * Deferral) are skipped, because every later step is guarded by `result.exit === 0`. Half 2 hands that row to the real
 * onDagNodeFailed with a dependent: the retry resumes the real runJobDone at the deliverable step
 * (`--resume-from deliverable`), so sniper + Proof-GT run before the landing; no resume wired fails closed.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { onDagNodeFailed, type NodeFailure } from '../scripts/lib/dag-runner.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from '../scripts/lib/host-deliverable-gate.mts'
import type { GitRun } from '../scripts/lib/landed-on-main.mts'

const dir = mkdtempSync(join(tmpdir(), 'dag-deliv-retry-gates-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const BASE = 'b'.repeat(40)
const TIP = 'a'.repeat(40)
const factGit: GitRun = args => {
  if (args[0] === 'rev-parse') return { status: 0, stdout: `${TIP}\n`, stderr: '' }
  if (args[0] === 'rev-list') return { status: 0, stdout: '2\n', stderr: '' }
  return { status: 0, stdout: '', stderr: '' }
}

test('deliverable-fault DAG retry never lands a tip whose sniper / Proof-GT gates were skipped', async () => {
  const gatesRun: string[] = []
  const resultsDir = join(dir, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const job = {
    stream: 's1',
    mode: 'implement',
    branch: 'agents/s1',
    baseSha: BASE,
    autoMerge: true,
    deferMerge: true,
    sniperVerify: true,
    proveFlip: true,
    noPreEnqueueCheck: true, // hermetic: the pre-enqueue check is the merge gate's own (not asserted here)
  }
  const ctxFile = join(resultsDir, 'ctx.json')
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: dir, resultsDir, jobs: { s1: job } }))
  const logFile = join(resultsDir, 'job.log')
  writeFileSync(logFile, '[kovo-dispatch] DONE status=clean exit=0 stream=s1\n')
  const state = join(dir, 'state')
  const env = {
    PATH: process.env.PATH,
    HOME: dir,
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(dir, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
  }
  const runJobDone = (argv: string[], hostDeliverableGate: () => unknown) =>
    results.runJobDone(argv, {
      env: { ...env, JOB_NAME: 's1', JOB_EXIT: '0', JOB_LOG: logFile, JOB_NODE: 'node-a' },
      stderr: { write: () => true },
      git: factGit,
      hostDeliverableGate,
      runSniperVerify: async () => {
        gatesRun.push('sniper')
        return { ok: true }
      },
      proofGtEnqueueGates: () => {
        gatesRun.push('proof-gt')
        return { kind: 'pass' }
      },
      preGateOxfmt: () => {},
    })
  const results = (await import(
    new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
  )) as { runJobDone: (argv: string[], deps: Record<string, unknown>) => Promise<number> }
  await runJobDone(['--ctx', ctxFile], () => ({
    ok: false,
    detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
    why: 'pool saturated',
  }))
  const readRow = () =>
    JSON.parse(readFileSync(join(resultsDir, 's1.json'), 'utf8')) as {
      exit: number
      detail: string | null
      mergePending?: boolean
    }
  const row = readRow()
  assert.equal(row.detail, DELIVERABLE_CHECK_INFRA_FAULT_DETAIL)
  assert.deepEqual(
    gatesRun,
    [],
    'job-done skipped sniper + Proof-GT on the faulted row (scenario premise)',
  )

  // Half 2: the DAG early-failure hook on that row, with one dependent waiting on it.
  let gatesAtLand: string[] | null = null
  const land = async () => {
    gatesAtLand = [...gatesRun]
    return { exit: 0, detail: null }
  }
  const failure: NodeFailure = {
    exit: row.exit,
    detail: row.detail,
    branch: 'agents/s1',
    baseSha: BASE,
    landedOnMainline: false,
    verdict: null,
    land,
    // The production seam (deliverable-retry-resume.mts): job-done resumed at the deliverable step, then the
    // first-pass landing of its row.
    resumeJobDone: async () => {
      await runJobDone(['--ctx', ctxFile, '--resume-from', 'deliverable'], () => ({
        ok: true,
        why: 'ok',
      }))
      const resumed = readRow()
      if (resumed.exit !== 0 || !resumed.mergePending) return resumed
      return land()
    },
  }
  const out = await onDagNodeFailed('s1', failure, {
    nodes: [
      { id: 's1', dependsOn: [] },
      { id: 's2', dependsOn: ['s1'] },
    ],
    runId: () => 'run-1',
    git: factGit,
    env: { KOVO_STATE_DIR: join(dir, 'dag-state'), HOME: dir },
    say: () => {},
  })
  assert.equal(out.salvaged, true)
  assert.deepEqual(
    [...((gatesAtLand ?? []) as string[])].sort(),
    ['proof-gt', 'sniper'],
    'the retry landed only after the skipped job-done gates re-ran',
  )
})

test('deliverable-fault DAG retry with no job-done resume wired never lands (fail closed)', async () => {
  let landed = false
  const out = await onDagNodeFailed(
    's1',
    {
      exit: 75,
      detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL,
      branch: 'agents/s1',
      baseSha: BASE,
      landedOnMainline: false,
      verdict: null,
      land: async () => {
        landed = true
        return { exit: 0, detail: null }
      },
      resumeJobDone: null,
    },
    {
      nodes: [
        { id: 's1', dependsOn: [] },
        { id: 's2', dependsOn: ['s1'] },
      ],
      runId: () => 'run-1',
      git: factGit,
      env: { KOVO_STATE_DIR: join(dir, 'dag-state-unwired'), HOME: dir },
      say: () => {},
    },
  )
  assert.equal(landed, false)
  assert.equal(out.salvaged, false)
})
