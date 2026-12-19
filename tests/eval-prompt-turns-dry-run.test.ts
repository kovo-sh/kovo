/**
 * Rung-1 real-process pin (< 5s, `$0`, offline) for `scripts/eval-prompt-turns.mts --mode dry-run`: the frozen
 * decision-point fixtures assemble through the live prompt builders, every grader passes its positive mock, and no
 * fixture grades a retired SDK member (the `kovo.matrix` adoption category is gone with the member).
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

test('eval-prompt-turns --mode dry-run assembles 16 fixtures over 4 live decision categories', async t => {
  const out = await spawnAsync(
    t,
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'eval-prompt-turns.mts'), '--mode', 'dry-run'],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(out.status, 0, `${out.stdout}\n${out.stderr}`)
  assert.match(out.stdout, /dry-run: 16 fixtures assembled/)
  for (const category of [
    'no_redundant_dry_run',
    'fast_root_spawn',
    'idp_signin_adoption',
    'canary_hit_to_prove',
  ])
    assert.match(out.stdout, new RegExp(`positive mocks ${category}: 4/4`))
  assert.doesNotMatch(out.stdout, /matrix_adoption|kovo\.matrix/)
})
