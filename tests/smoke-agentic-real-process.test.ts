/** Real-process smoke battery: `scripts/smoke-agentic.ts` Tier 0 runs, and its Tier 1 cells are planned as cold runs. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { parseSmokeArgs, planTierOne } from '../scripts/smoke-agentic.ts'

test('Tier 0 dismisses every archetype in a real process', t => {
  const outDir = mkdtempSync(join(tmpdir(), 'smoke-agentic-'))
  t.after(() => rmSync(outDir, { recursive: true, force: true }))
  const run = spawnSync(
    process.execPath,
    [
      'scripts/smoke-agentic.ts',
      '--tier',
      '0',
      '--skip-worker-gate',
      '--json',
      '--out-dir',
      outDir,
    ],
    { encoding: 'utf8', timeout: 60_000 },
  )
  assert.equal(run.status, 0, run.stderr)
  assert.match(run.stdout, /"pass": true/)
})

test('lift and rotation cells run cold', () => {
  const plans = planTierOne(parseSmokeArgs(['--seed', '1']))
  assert.deepEqual(
    plans.map(plan => [plan.id, plan.source]),
    [
      ['lift', 'cold'],
      ['rotation', 'cold'],
      ['trap', 'local'],
    ],
  )
})

for (const flag of ['--resume-snapshot', '--snapshot-after-floor'])
  test(`the real benchmark CLI refuses the retired ${flag} flag`, () => {
    const run = spawnSync(process.execPath, ['scripts/benchmark-realistic.ts', flag, 'some-dir'], {
      encoding: 'utf8',
      timeout: 60_000,
    })
    assert.notEqual(run.status, 0)
    assert.match(run.stderr, new RegExp(`unknown flag.*${flag}`))
  })
