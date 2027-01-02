/**
 * QA f79484f9e P1 (force-land attributeGate): an infra-retried attempt leaves `infraFaults` and its gate log on the
 * ticket; a later REAL verdict (a queued-recheck STATIC_COLLISION, `markFailed` queuedOnly) must replace them, or
 * force-land reads the earlier attempt's no-verdict as this one's and admits a static collision as `no_verdict`.
 * Positive control: a ticket whose LAST attempt exhausted the infra budget still force-lands as `no_verdict`.
 * Hermetic: temp repo + bare origin, temp queue / gate state dirs, the real queue lib and force-land CLI.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { type ForceLandTicket, checkForceLand } from '../scripts/lib/merge-train-force-land.mts'
import { RETRY_BUDGET } from '../scripts/lib/merge-infra-verdict.mts'
import { MERGE_STATUS } from '../scripts/lib/merge-status.mts'
import {
  containersLeftResult,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { forceLandFixture } from './helpers/force-land-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// `withQueue` / `applyBatchResults` are queue internals outside the typed `.d.mts` surface.
const { applyBatchResults, markFailed } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-settlement.mts')).href
)
const { enqueueBranch } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)
const { readQueue, withQueue } = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue-store.mts')).href
)

const BRANCH = 'agents/tool'

/** One claimed attempt of `sha` that ended in an infra fault naming no verdict (gate log `logPath`). */
function infraAttempt(file: string, sha: string, logPath: string) {
  withQueue(file, (q: { entries: Record<string, unknown>[] }) => {
    const e = q.entries.find(x => x.branch === BRANCH)!
    Object.assign(e, {
      state: 'in_flight',
      claimedBy: process.pid,
      claimedAt: new Date().toISOString(),
    })
  })
  const row = {
    branch: BRANCH,
    sha,
    status: MERGE_STATUS.UNRESOLVED,
    outcome: 'infra_fault',
    fault: 'no_verdict',
    note: 'gate worker gave no verdict',
    logPath,
  }
  return applyBatchResults([{ branch: BRANCH, sha }], [row], { file, mainSha: 'c'.repeat(40) })
}

const ticketOf = (file: string): ForceLandTicket & Record<string, unknown> =>
  readQueue(file).entries.find((e: { branch: string }) => e.branch === BRANCH)

test('a STATIC_COLLISION after an infra retry is never force-landed as no_verdict', t => {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, { 'scripts/tool.mts': 'export const a = 2\n' })
  enqueueBranch({ branch: BRANCH, sha }, { file: s.queueFile, repo: s.repo })
  const infraLog = join(s.stateDir, 'infra.log')
  writeFileSync(infraLog, 'merge-batch: gate worker unreachable; no verdict\n')
  const r = infraAttempt(s.queueFile, sha, infraLog)
  assert.deepEqual(r.requeued, [BRANCH])
  assert.deepEqual(
    [ticketOf(s.queueFile).infraFaults, ticketOf(s.queueFile).logPath],
    [1, infraLog],
  )
  // merge-train-queued-recheck: a real verdict on the queued ticket.
  const ok = markFailed(BRANCH, sha, {
    file: s.queueFile,
    status: MERGE_STATUS.STATIC_COLLISION,
    reason: 'queued recheck: typecheck collides with main',
    mainSha: 'c'.repeat(40),
    queuedOnly: true,
  })
  assert.equal(ok, true)
  const tk = ticketOf(s.queueFile)
  assert.deepEqual(
    [tk.state, tk.status, tk.infraFaults, tk.logPath],
    ['failed', MERGE_STATUS.STATIC_COLLISION, 0, null],
    'the real verdict replaces the infra attempt facts',
  )
  const env = { repo: s.repo, queueDir: s.queueDir, stateDir: s.stateDir, tickets: [tk] }
  const c = checkForceLand(env, BRANCH)
  assert.equal(c.kind, 'refused', JSON.stringify(c))
  assert.equal(c.kind === 'refused' && c.code, 'no_gate_log')
  const cli = s.cli(BRANCH)
  assert.equal(cli.status, 1, cli.stderr)
  assert.match(cli.stderr, /FORCE_LAND_REFUSED branch=agents\/tool reason=no_gate_log/)
  assert.equal(s.git(s.origin, 'rev-parse', 'main') === sha, false, 'nothing landed')
})

test('a ticket whose last attempt exhausted the infra budget still force-lands as no_verdict', t => {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, { 'scripts/tool.mts': 'export const a = 3\n' })
  enqueueBranch({ branch: BRANCH, sha }, { file: s.queueFile, repo: s.repo })
  const infraLog = join(s.stateDir, 'infra.log')
  writeFileSync(infraLog, 'merge-batch: gate worker unreachable; no verdict\n')
  for (let i = 0; i < RETRY_BUDGET; i++) infraAttempt(s.queueFile, sha, infraLog)
  const tk = ticketOf(s.queueFile)
  assert.deepEqual([tk.state, tk.infraFaults, tk.logPath], ['failed', RETRY_BUDGET, infraLog])
  const env = { repo: s.repo, queueDir: s.queueDir, stateDir: s.stateDir, tickets: [tk] }
  const c = checkForceLand(env, BRANCH)
  assert.equal(c.kind, 'eligible', JSON.stringify(c))
  assert.deepEqual(c.kind === 'eligible' && c.attribution, [{ test: '-', kind: 'no_verdict' }])
  // The same ticket, had the container suites of its check given way: no pass, so it stands in for no gate.
  const result = containersLeftResult('docker suites: a landing goes first', 1, undefined)
  recordPreEnqueueVerdict(s.queueDir, {
    branch: BRANCH,
    sha,
    result,
    askedAt: new Date().toISOString(),
  })
  const left = checkForceLand(env, BRANCH)
  assert.equal(left.kind === 'refused' && left.code, 'no_passing_receipt', JSON.stringify(left))
})

test('a terminal real gate verdict after an infra retry clears infraFaults too', t => {
  const s = forceLandFixture(t)
  const sha = s.head(BRANCH, { 'scripts/tool.mts': 'export const a = 4\n' })
  enqueueBranch({ branch: BRANCH, sha }, { file: s.queueFile, repo: s.repo })
  const infraLog = join(s.stateDir, 'infra.log')
  writeFileSync(infraLog, 'no verdict\n')
  infraAttempt(s.queueFile, sha, infraLog)
  withQueue(s.queueFile, (q: { entries: Record<string, unknown>[] }) => {
    Object.assign(q.entries[0], { state: 'in_flight', claimedBy: process.pid })
  })
  const row = { branch: BRANCH, sha, status: MERGE_STATUS.GATE_FAILED, logPath: s.redLog }
  applyBatchResults([{ branch: BRANCH, sha }], [row], {
    file: s.queueFile,
    mainSha: 'c'.repeat(40),
  })
  const tk = ticketOf(s.queueFile)
  assert.deepEqual([tk.state, tk.infraFaults, tk.logPath], ['failed', 0, s.redLog])
})
