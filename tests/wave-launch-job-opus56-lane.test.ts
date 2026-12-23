/**
 * QA d1ddc349f: a wave-ledger launch plan and `validateDispatchJobs` share ONE opus-56 lane predicate
 * (`opus56LaneProblem`), so `approve` refuses an opus-56 job on a kernel / R3-05 lane the dispatcher would refuse
 * with OPUS56_LANE_REFUSED. Real-process: spawns `scripts/wave-ledger.mts register` + `approve`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { waveLaunchJobProblem } from '../scripts/lib/wave-launch-job.mts'

const SCRIPT = new URL('../scripts/wave-ledger.mts', import.meta.url).pathname
const base = { brief: 'b.md', lease: ['scripts/x.mts'], model: 'opus-56', allowKernel: false }

test('opus-56 kernel / review lanes are refused; non-kernel opus-56 and kernel opus pass', () => {
  assert.match(String(waveLaunchJobProblem({ ...base, allowKernel: true })), /OPUS56_LANE_REFUSED/)
  assert.match(String(waveLaunchJobProblem({ ...base, kernelReview: true })), /OPUS56_LANE_REFUSED/)
  assert.equal(waveLaunchJobProblem(base), null)
  assert.equal(waveLaunchJobProblem({ ...base, model: 'opus', allowKernel: true }), null)
})

test('wave-ledger approve refuses an opus-56 allowKernel plan end to end', () => {
  const dir = mkdtempSync(join(tmpdir(), 'wave-opus56-'))
  try {
    const state = join(dir, 'ledger.json')
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [SCRIPT, ...args, '--state', state], { encoding: 'utf8' })
    const reg = run('register', '--wave', 'w1', '--room', 'r1', '--streams', 's1')
    assert.equal(reg.status, 0, reg.stderr)
    const plan = (job: object) => {
      const p = join(dir, 'plan.json')
      writeFileSync(p, JSON.stringify({ deps: [], jobs: { s1: job } }))
      return run('approve', '--wave', 'w1', '--plan', p, '--by', 'op')
    }
    const bad = plan({ ...base, allowKernel: true })
    assert.notEqual(bad.status, 0)
    assert.match(bad.stderr + bad.stdout, /OPUS56_LANE_REFUSED/)
    const ok = plan(base)
    assert.equal(ok.status, 0, ok.stderr)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
