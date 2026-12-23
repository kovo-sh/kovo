/**
 * QA held-out integrity guard: `--held-out --reuse-recon` must never reuse a Phase-0 recon snapshot
 * across held-out salts. The CLI refuses it (SNAPSHOT_HELDOUT_REFUSED, same as the run-snapshot path)
 * without `--allow-heldout-snapshot`; with the flag, the cache key is bound to the salt.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { Briefing } from '../benchmarks/realistic-bench/lib/types.ts'
import { parseRealisticArgs } from '../scripts/benchmark-realistic-args.ts'
import type { CellPlan } from '../scripts/benchmark-realistic-cell-support.ts'
import { planCellReconCache } from '../scripts/benchmark-realistic-cell-steps.ts'

const SALT_A = 'synthetic-test-salt-a-0123456789ab'
const SALT_B = 'synthetic-test-salt-b-0123456789ab'
const reconDir = mkdtempSync(join(tmpdir(), 'recon-heldout-'))
after(() => rmSync(reconDir, { recursive: true, force: true }))

test('real CLI refuses --held-out --reuse-recon without the operator flag', () => {
  const result = spawnSync(
    process.execPath,
    [
      'scripts/benchmark-realistic.ts',
      '--held-out',
      '--seeds',
      '1000001',
      '--mode',
      'black-box',
      '--reuse-recon',
      reconDir,
    ],
    { encoding: 'utf8', env: { ...process.env, KOVO_RB_HELDOUT_SALT: SALT_A }, timeout: 30_000 },
  )
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /SNAPSHOT_HELDOUT_REFUSED/)
})

test('held-out recon cache key is bound to the salt (black-box: no routes in the variant hash)', () => {
  const argv = [
    '--held-out',
    '--seeds',
    '1000001',
    '--mode',
    'black-box',
    '--reuse-recon',
    reconDir,
    '--allow-heldout-snapshot',
  ]
  const planFor = (salt: string) => {
    const previous = process.env.KOVO_RB_HELDOUT_SALT
    process.env.KOVO_RB_HELDOUT_SALT = salt
    try {
      const args = parseRealisticArgs(argv, { KOVO_RB_HELDOUT_SALT: salt })
      return planCellReconCache({
        args,
        app: args.apps[0]!,
        seed: 1_000_001,
        loginPath: null,
        briefing: { apiReference: undefined } as unknown as Briefing,
        plan: { personas: [{ handle: 'p1' }] } as unknown as CellPlan,
        resumeRequested: false,
      })
    } finally {
      if (previous === undefined) delete process.env.KOVO_RB_HELDOUT_SALT
      else process.env.KOVO_RB_HELDOUT_SALT = previous
    }
  }
  const a = planFor(SALT_A)
  const b = planFor(SALT_B)
  assert.equal(a.requested, true)
  assert.notEqual(a.key, b.key, 'salt-A snapshot must not key a salt-B cell')
  assert.notEqual(a.path, b.path)
  assert.equal(planFor(SALT_A).key, a.key, 'same salt keeps a stable key')
})
