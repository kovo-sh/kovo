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
 *   5. Parity gate: a kernel file vacated by a recorded W4 move is bound by the commit's corpus only when that
 *      corpus covers a live kernel file the same diff touches; unrecorded demotions stay uncovered (fail closed).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { normalizeMethodToken } from '../src/server/kernel/receipts/composite-host.ts'
import { evaluateParityGate } from '../scripts/check-contract-change.ts'
import { classifyKernelFile, scanKernelFilePurity } from '../scripts/check-kernel-purity.ts'
import {
  CONFIRMATION_ENTRY_ROOTS,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  scanSourceForVerdictTripwires,
} from '../scripts/gen-kernel-manifest.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const COMPOSITE_HOST = 'src/server/kernel/receipts/composite-host.ts'
// A live kernel file covered by arch-w4a2-verify-demotion-fp that verify/inline/exec-verify.ts does not import.
const UNRELATED_KERNEL = 'src/server/composite-terminal.ts'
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

// ---------------------------------------------------------------------------
// 5. Parity gate binding for kernel files vacated by a recorded W4 move
// ---------------------------------------------------------------------------

function syntheticDiff(files: readonly string[]): string {
  return files.map(f => `diff --git a/${f} b/${f}\n--- a/${f}\n+++ b/${f}\n@@ -1 +1 @@\n-export const v = 1\n+export const v = 2\n`).join('')
}

test('W4-A2.5: a ledger-vacated kernel path is bound by the corpus only alongside a covered live kernel file', () => {
  const RETIRED_UNRECORDED = 'src/server/retired-unrecorded-kernel-file.ts'
  const gate = (files: readonly string[]) => evaluateParityGate({
    diffText: syntheticDiff(files),
    commitMessages: 'arch(w4a2): demotion\n\nParity-case: arch-w4a2-verify-demotion-fp',
    mode: 'strict',
    rootDir: REPO_ROOT,
    baseKernelFiles: new Set([EXEC_VERIFY_SHIM, RETIRED_UNRECORDED, COMPOSITE_HOST, UNRELATED_KERNEL]),
    headKernelFiles: new Set([COMPOSITE_HOST, UNRELATED_KERNEL]),
  })
  const bound = gate([EXEC_VERIFY_SHIM, COMPOSITE_HOST, UNRELATED_KERNEL])
  assert.equal(bound.ok, true, bound.reason ?? '')
  assert.deepEqual(bound.uncoveredKernelFiles, [])

  const alone = gate([EXEC_VERIFY_SHIM])
  assert.equal(alone.ok, false, 'a vacated path with no covered live kernel file in the same diff must stay uncovered')
  assert.deepEqual(alone.uncoveredKernelFiles, [EXEC_VERIFY_SHIM])

  const unrecorded = gate([RETIRED_UNRECORDED, COMPOSITE_HOST])
  assert.equal(unrecorded.ok, false, 'a kernel file leaving the manifest without a ledger move must stay uncovered')
  assert.deepEqual(unrecorded.uncoveredKernelFiles, [RETIRED_UNRECORDED])

  // R3-05 review hardening: touching an UNRELATED live kernel file (composite-terminal.ts, not imported by
  // verify/inline/exec-verify.ts) must NOT excuse the vacated exec-verify.ts path.
  const piggyback = gate([EXEC_VERIFY_SHIM, UNRELATED_KERNEL])
  assert.equal(piggyback.ok, false, 'unrelated touched+covered live kernel file must not excuse a vacated move source')
  assert.deepEqual(piggyback.uncoveredKernelFiles, [EXEC_VERIFY_SHIM])
})

test('W4-A2.5 (R3-05 review): parity gate rejects fake/non-shim/type-only move-ledger entries on demotion', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w4a2-parity-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  mkdirSync(join(dir, 'src/server/kernel'), { recursive: true })
  mkdirSync(join(dir, 'src/server/verify'), { recursive: true })
  mkdirSync(join(dir, 'tests/parity/corpus'), { recursive: true })
  const KERNEL_K = 'src/server/kernel/verdict.ts'
  const MOVED_FROM = 'src/server/old-shell.ts'
  const MOVED_TO = 'src/server/verify/new-shell.ts'
  writeFileSync(join(dir, KERNEL_K), 'export function check() { return false }\nexport type K = { ok: boolean }\n')
  writeFileSync(join(dir, 'scripts/kernel-manifest.json'), JSON.stringify({ version: 1, files: [KERNEL_K] }))
  writeFileSync(join(dir, 'scripts/path-moves.json'), JSON.stringify({
    version: 1,
    moves: [{ from: MOVED_FROM, to: MOVED_TO, wave: 'W4', shimExpiresWave: 'W4-D', kind: 'move' }],
  }))
  writeFileSync(join(dir, 'tests/parity/corpus/case-fp.json'), JSON.stringify({
    id: 'case-fp', side: 'fp', expected: { confirmed: false }, covers: { files: [KERNEL_K] },
  }))
  const run = () => evaluateParityGate({
    diffText: syntheticDiff([MOVED_FROM, KERNEL_K]),
    commitMessages: 'arch: demote\n\nParity-case: case-fp',
    mode: 'strict',
    rootDir: dir,
    baseKernelFiles: new Set([MOVED_FROM, KERNEL_K]),
    headKernelFiles: new Set([KERNEL_K]),
  })

  // Case 1: move source still has executable code (not a pure re-export shim) -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export function smuggled() { return true }\n')
  writeFileSync(join(dir, MOVED_TO), 'import { check } from "../kernel/verdict.ts"\nexport const run = check\n')
  assert.equal(run().ok, false, 'non-shim move source must fail closed')

  // Case 2: shim re-exports an unrecorded module -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export * from "./kernel/verdict.ts"\n')
  assert.equal(run().ok, false, 'shim pointing outside recorded move target must fail closed')

  // Case 3: valid shim, but destination only has a type-only import of the covered kernel file -> fail closed
  writeFileSync(join(dir, MOVED_FROM), 'export * from "./verify/new-shell.ts"\n')
  writeFileSync(join(dir, MOVED_TO), 'import type { K } from "../kernel/verdict.ts"\nexport const k: K = { ok: false }\n')
  assert.equal(run().ok, false, 'type-only import in demoted shell must not bind a vacated move source')

  // Case 4: valid shim + destination value-imports the touched+covered live kernel file -> passes
  writeFileSync(join(dir, MOVED_TO), 'import { check } from "../kernel/verdict.ts"\nexport const run = check\n')
  assert.equal(run().ok, true, 'verified D3=A shim whose destination value-imports the covered live kernel file must pass')
})
