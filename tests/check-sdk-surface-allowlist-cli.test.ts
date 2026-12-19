/**
 * Rung-1 real-process pin (< 5s, `$0`, offline) for `scripts/check-sdk-surface-allowlist.ts`: the live runtime
 * `kovoApi`, `SDK_SURFACE_SPEC.members` and the rendered `KovoSandbox` agree key-for-key with no stale pending v1 entry
 * (the retired `kovo.matrix` member left all three surfaces and `PENDING_V1_KOVO_MEMBERS` together).
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { PENDING_V1_KOVO_MEMBERS } from '../scripts/check-sdk-surface-allowlist.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

test('check-sdk-surface-allowlist --json passes on the live tree with kovo.matrix fully retired', async t => {
  const out = await spawnAsync(
    t,
    process.execPath,
    [join(REPO_ROOT, 'scripts', 'check-sdk-surface-allowlist.ts'), '--root', REPO_ROOT, '--json'],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(out.status, 0, `${out.stdout}\n${out.stderr}`)
  const [doc, verdict] = out.stdout.trim().split('\n')
  assert.deepEqual(JSON.parse(doc!), { violations: [] })
  assert.equal(verdict, 'check-sdk-surface-allowlist: PASS')
  assert.ok(!PENDING_V1_KOVO_MEMBERS.includes('matrix'))
})
