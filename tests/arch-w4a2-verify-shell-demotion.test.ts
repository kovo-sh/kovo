// @kernel @fixes R3-05
/**
 * Stream W4-A2 (Wave 4-A Tier-A demotion, `D1=A` / `D6=B`):
 *   1. (retired: `src/server/kernel/receipts/composite-host.ts` lost its last caller and was deleted by DJ-BL6-S3B.)
 *   2. (retired: the prod-dead script-replay verdict core was deleted by BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR.)
 *   3. Manifest membership: the deleted kernel/receipts/composite-host.ts is neither an entry root nor a manifest
 *      file; the demoted inline verification shell and its D3=A shim are outside the manifest and carry no
 *      verdict tripwire hits.
 *   4. Move ledger + shim parity for the W4 `src/server/verify/{inline,rpc,script}/` moves.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CONFIRMATION_ENTRY_ROOTS,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  scanSourceForVerdictTripwires,
} from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const COMPOSITE_HOST = 'src/server/kernel/receipts/composite-host.ts'
const EXEC_VERIFY_SHIM = 'src/server/exec-verify.ts'
const EXEC_VERIFY_SHELL = 'src/server/verify/inline/exec-verify.ts'

// ---------------------------------------------------------------------------
// 3. Manifest membership, purity, tripwires
// ---------------------------------------------------------------------------

test('W4-A2.3: the deleted kernel/receipts/composite-host.ts left the kernel; the demoted shell and shim are outside the manifest', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT).files
  assert.equal(manifest.has(COMPOSITE_HOST), false)
  assert.equal(existsSync(join(REPO_ROOT, COMPOSITE_HOST)), false, `${COMPOSITE_HOST}: zero-caller module deleted by DJ-BL6-S3B`)
  assert.equal(manifest.has(EXEC_VERIFY_SHIM), false)
  assert.equal(manifest.has(EXEC_VERIFY_SHELL), false)
  assert.deepEqual([...manifest].filter(f => f.startsWith('src/server/verify/')), [], 'no src/server/verify/** shell may join the kernel')

  const roots = new Map(CONFIRMATION_ENTRY_ROOTS.map(r => [r.file, r.symbols]))
  assert.equal(roots.has(EXEC_VERIFY_SHIM), false)
  assert.equal(roots.has(COMPOSITE_HOST), false)
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [])

  assert.equal(existsSync(join(REPO_ROOT, EXEC_VERIFY_SHIM)), false, `${EXEC_VERIFY_SHIM}: D3=A shim must be deleted after W4-D`)
  assert.deepEqual(scanSourceForVerdictTripwires(EXEC_VERIFY_SHELL, readFileSync(join(REPO_ROOT, EXEC_VERIFY_SHELL), 'utf8')), [], `${EXEC_VERIFY_SHELL} must not produce verdicts`)
})
