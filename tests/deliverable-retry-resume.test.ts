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
} from '../scripts/lib/deliverable-retry-resume.mts'
import { DELIVERABLE_CHECK_INFRA_FAULT_DETAIL } from '../scripts/lib/host-deliverable-gate.mts'

const root = mkdtempSync(join(tmpdir(), 'deliv-resume-'))
after(() => rmSync(root, { recursive: true, force: true }))
const SELF = fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url))
const REPO = fileURLToPath(new URL('..', import.meta.url))

function fixture(name: string, jobs: Record<string, unknown>) {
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
    settleRow: async (bj: ResumeBatchJob) => {
      const result = JSON.parse(readFileSync(join(resultsDir, `${bj.name}.json`), 'utf8'))
      settled.push({ bj, result })
      return { exit: result.exit, detail: result.detail }
    },
  }
  rmSync(tmp, { recursive: true, force: true }) // executePlan removed it before the DAG hook runs
  return { tmp, deps, settled, lines }
}

const faulted = { stream: 's1', exit: 75, detail: DELIVERABLE_CHECK_INFRA_FAULT_DETAIL }
const green = { stream: 's2', exit: 0, detail: null }
const bjs: ResumeBatchJob[] = [
  { name: 's1', node: 'node-a', logPath: null },
  { name: 's2', node: 'node-b', logPath: null },
]

test('only a deliverable-fault row is armed; the real job-done hook re-runs, then the first-pass settle', async () => {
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
  assert.match(fx.lines.join(''), /DELIVERABLE_RESUME_HOOK_FAILED job=s1/)
  assert.equal(existsSync(fx.tmp), false)
})
