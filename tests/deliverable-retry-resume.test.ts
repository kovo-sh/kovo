/**
 * deliverable-retry-resume.mts end to end: the retry spawns the REAL `kovo-dispatch.mjs job-done --resume-from
 * deliverable` hook as an async child, then settles its fresh result through the caller's first-pass settle; a
 * result-less resume fails closed (never settled, never landed) and the run's scratch dir is removed either way.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attachDeliverableResume,
  type ResumeBatchJob,
  type ResumeSettledRow,
} from '../scripts/lib/deliverable-retry-resume.mts'
import { PREFLIGHT_INFRA_FAULT } from '../scripts/lib/dag-runner.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from '../scripts/lib/host-deliverable-gate.mts'

const root = mkdtempSync(join(tmpdir(), 'deliv-resume-'))
after(() => rmSync(root, { recursive: true, force: true }))
const SELF = fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url))
const REPO = fileURLToPath(new URL('..', import.meta.url))

type LandRow = (row: ResumeSettledRow) => Promise<ResumeSettledRow>
const identityLand: LandRow = async row => row // main / held job: settle already did the landing

function fixture(name: string, jobs: Record<string, unknown>, landRow: LandRow = identityLand) {
  const tmp = join(root, name)
  const resultsDir = join(tmp, 'results')
  mkdirSync(resultsDir, { recursive: true })
  const env = {
    PATH: process.env.PATH,
    HOME: root,
    KOVO_STATE_DIR: join(root, `${name}-state`),
    KOVO_TMPDIR: join(root, 'tmp'),
  }
  const settled: Array<{ bj: ResumeBatchJob; result: unknown }> = []
  const landed: ResumeSettledRow[] = []
  const lines: string[] = []
  const deps = {
    tmp,
    ctxFile: join(tmp, 'ctx.json'),
    ctxJson: { repoRoot: REPO, resultsDir, jobs },
    resultsDir,
    repoRoot: REPO,
    self: SELF,
    env,
    stderr: { write: (s: string) => void lines.push(s) },
    stop: undefined,
    settleRow: async (bj: ResumeBatchJob) => {
      const result = JSON.parse(readFileSync(join(resultsDir, `${bj.name}.json`), 'utf8'))
      settled.push({ bj, result })
      return { stream: bj.name, exit: result.exit, detail: result.detail }
    },
    landRow: async (row: ResumeSettledRow) => {
      landed.push(row)
      return landRow(row)
    },
  }
  rmSync(tmp, { recursive: true, force: true }) // executePlan removed it before the DAG hook runs
  return { tmp, deps, settled, landed, lines }
}

const faulted = { stream: 's1', exit: 75, detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL }
const green = { stream: 's2', exit: 0, detail: null }
const bjs: ResumeBatchJob[] = [
  { name: 's1', node: 'node-a', logPath: null },
  { name: 's2', node: 'node-b', logPath: null },
]

test('a preflight-fault row is armed too (a target node lands through it); a preflight verdict never is', () => {
  const fx = fixture('armed', {})
  const armed = (detail: string) =>
    'resumeJobDone' in attachDeliverableResume([{ ...faulted, detail }], bjs, fx.deps)[0]!
  assert.equal(armed(PREFLIGHT_INFRA_FAULT), true)
  assert.equal(armed('preflight-gate-failed'), false)
})

test('only an infra-fault row is armed; the real job-done hook re-runs, then the first-pass settle', async () => {
  const job = { stream: 's1', mode: 'research', branch: null, autoMerge: false, out: null }
  const fx = fixture('pass', { s1: job })
  const [a, b] = attachDeliverableResume([faulted, green], bjs, fx.deps) as Array<
    Record<string, unknown>
  >
  assert.equal(typeof a.resumeJobDone, 'function')
  assert.equal('resumeJobDone' in b, false)
  const out = await (a.resumeJobDone as () => Promise<{ exit: number; detail: string | null }>)()
  assert.deepEqual(out, { exit: 0, detail: null })
  assert.equal(fx.settled.length, 1)
  assert.equal(fx.settled[0].bj.node, null) // no second post-job cooldown lease
  const result = fx.settled[0].result as { node: string; exit: number }
  assert.equal(result.node, 'node-a') // the hook kept the job's own node
  assert.equal(existsSync(fx.tmp), false) // scratch dir removed again
})

test('a result-less resume fails closed: the original fault stays, nothing settles', async () => {
  const fx = fixture('missing', {}) // the hook finds no job: exits 0 without a result file
  const [a] = attachDeliverableResume([faulted], bjs, fx.deps) as Array<Record<string, unknown>>
  const out = await (a.resumeJobDone as () => Promise<{ exit: number; detail: string | null }>)()
  assert.deepEqual(out, { exit: 75, detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL })
  assert.equal(fx.settled.length, 0)
  assert.equal(fx.landed.length, 0) // never landed
  assert.match(fx.lines.join(''), /DELIVERABLE_RESUME_HOOK_FAILED job=s1/)
  assert.equal(existsSync(fx.tmp), false)
})

test('pmr-fe0548e32e3e: a target job is green only once the post-settle target landing lands it', async () => {
  // A --target-branch job never defers to the merge train: settle returns exit 0 having landed nothing, and the
  // first pass lands it afterwards (landRowsOnTarget). The resume must run that landing and publish its verdict.
  const job = { stream: 's1', mode: 'research', branch: null, autoMerge: false, out: null }
  const conflict: LandRow = async row => ({ ...row, exit: 1, detail: 'int-merge-conflict' })
  const fx = fixture('target', { s1: job }, conflict)
  const [a] = attachDeliverableResume([faulted], bjs, fx.deps) as Array<Record<string, unknown>>
  const out = await (a.resumeJobDone as () => Promise<{ exit: number; detail: string | null }>)()
  assert.deepEqual(out, { exit: 1, detail: 'int-merge-conflict' }) // never reported landed
  assert.equal(fx.settled.length, 1)
  assert.deepEqual(fx.landed, [{ stream: 's1', exit: 0, detail: null }]) // the settled row is what lands
  assert.equal(existsSync(fx.tmp), false)
})
