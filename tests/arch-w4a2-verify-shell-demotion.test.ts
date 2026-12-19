// @kernel @fixes R3-05
/**
 * Stream W4-A2 (Wave 4-A Tier-A demotion, `D1=A` / `D6=B`):
 *   1. `src/server/kernel/receipts/composite-host.ts` keeps only the live `normalizeMethodToken` + exchange view
 *      (its prod-dead host-origin / persistence-gate exports were deleted by BL-TRIM-COMPOSITE-HOST-AND-STRUCTURAL-DIFF).
 *   2. (retired: the prod-dead script-replay verdict core was deleted by BL-DELETE-DEAD-KERNEL-RECEIPTS-AND-RAR.)
 *   3. Manifest membership: kernel/receipts/composite-host.ts is an R3-05 kernel file with 0 purity violations;
 *      the demoted inline verification shell and its D3=A shim are outside the manifest and carry no
 *      verdict tripwire hits.
 *   4. Move ledger + shim parity for the W4 `src/server/verify/{inline,rpc,script}/` moves.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { normalizeMethodToken } from '../src/server/kernel/receipts/composite-host.ts'
import { classifyKernelFile, scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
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
// 1. composite-host.ts (normalizeMethodToken; host-origin / persistence-gate exports were prod-dead and deleted)
// ---------------------------------------------------------------------------

test('W4-A2.1: normalizeMethodToken uppercases real methods and nulls empty, wildcard and non-string tokens', () => {
  assert.equal(normalizeMethodToken(' patch '), 'PATCH')
  for (const raw of ['', '   ', 'any', 'ANY', null, undefined, 7]) assert.equal(normalizeMethodToken(raw), null)
})

// ---------------------------------------------------------------------------
// 3. Manifest membership, purity, tripwires
// ---------------------------------------------------------------------------

test('W4-A2.3: kernel/receipts/composite-host.ts is an R3-05 entry root; the demoted shell and shim are outside the manifest', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT).files
  assert.equal(manifest.has(COMPOSITE_HOST), true)
  assert.equal(manifest.has(EXEC_VERIFY_SHIM), false)
  assert.equal(manifest.has(EXEC_VERIFY_SHELL), false)
  assert.deepEqual([...manifest].filter(f => f.startsWith('src/server/verify/')), [], 'no src/server/verify/** shell may join the kernel')

  const roots = new Map(CONFIRMATION_ENTRY_ROOTS.map(r => [r.file, r.symbols]))
  assert.equal(roots.has(EXEC_VERIFY_SHIM), false)
  assert.deepEqual(roots.get(COMPOSITE_HOST), ['normalizeMethodToken'])
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [])

  for (const rel of [COMPOSITE_HOST]) {
    const src = readFileSync(join(REPO_ROOT, rel), 'utf8')
    assert.equal(classifyKernelFile(rel), 'verdict-core')
    assert.deepEqual(scanKernelFilePurity(rel, src, manifest), [], `${rel} must have 0 purity violations`)
    assert.ok(src.split('\n').length <= 600, `${rel} must stay <= 600 LOC`)
  }
  assert.equal(existsSync(join(REPO_ROOT, EXEC_VERIFY_SHIM)), false, `${EXEC_VERIFY_SHIM}: D3=A shim must be deleted after W4-D`)
  assert.deepEqual(scanSourceForVerdictTripwires(EXEC_VERIFY_SHELL, readFileSync(join(REPO_ROOT, EXEC_VERIFY_SHELL), 'utf8')), [], `${EXEC_VERIFY_SHELL} must not produce verdicts`)
})
