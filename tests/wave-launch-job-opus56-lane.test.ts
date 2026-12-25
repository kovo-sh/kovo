/**
 * A wave-ledger launch plan admits both Opus aliases (one model, claude-opus-5-6) on every kernel / R3-05 lane, as
 * the dispatcher does. Real-process: spawns `scripts/wave-ledger.mts register` + `approve`.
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

test('both Opus aliases pass on kernel / review lanes; a non-Claude kernel job is still refused', () => {
  for (const model of ['opus', 'opus-56'])
    for (const lane of [{}, { allowKernel: true }, { kernelReview: true }])
      assert.equal(waveLaunchJobProblem({ ...base, model, ...lane }), null)
  assert.match(
    String(waveLaunchJobProblem({ ...base, model: 'sol-fast', allowKernel: true })),
    /may never allow kernel files/,
  )
})

test('wave-ledger approve admits an opus-56 allowKernel plan end to end', () => {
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
    const bad = plan({ ...base, model: 'sol-fast', allowKernel: true })
    assert.notEqual(bad.status, 0)
    assert.match(bad.stderr + bad.stdout, /may never allow kernel files/)
    const ok = plan({ ...base, allowKernel: true })
    assert.equal(ok.status, 0, ok.stderr)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
