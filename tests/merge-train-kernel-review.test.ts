/**
 * Merge train R3-05 kernel review: kernel files check-kernel-review adjudicates as equivalent (format-
 * equivalent, type-only emit-equivalent, dead-export deletion) count as reviewed; kernel-lane paths in none of
 * those lists still fail closed.
 * Real child processes against a fake checker script on disk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'

const FMT = 'src/server/kernel/formatted.ts'
const TYPE_ONLY = 'src/server/kernel/oracles/type-only.ts'
const DEAD = 'src/server/kernel/dead-export.ts'
const MALFORMED = 'src/server/kernel/malformed-dead-export.ts'
// Real check-kernel-review.ts shape: `{ file, exports }` objects (KernelReviewEvalResult.deadExportDeletions).
const DEAD_EXPORT_DELETIONS = [{ file: DEAD, exports: ['unusedHelper'] }, MALFORMED]

function checker(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-kr-fmt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const script = join(dir, 'check-kernel-review.mjs')
  writeFileSync(
    script,
    `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() {
  return { ok: true, kernelFilesTouched: [], formatEquivalentFiles: [${JSON.stringify(FMT)}], typeOnlyEquivalentFiles: [${JSON.stringify(TYPE_ONLY)}], deadExportDeletions: ${JSON.stringify(DEAD_EXPORT_DELETIONS)}, violations: [] }
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.stdout.write(JSON.stringify(checkKernelReviewRepo()))
}
`,
  )
  return (special: string[]) =>
    trainKernelReview({ worktree: dir, baseRef: 'HEAD~1', special, script })
}

test('format-equivalent kernel files pass the train kernel review', t => {
  assert.deepEqual(checker(t)([FMT]), { ok: true, note: '' })
})

test('kernel-lane path absent from both touched and format-equivalent lists fails closed', t => {
  const res = checker(t)([FMT, 'src/server/kernel/other.ts'])
  assert.deepEqual(res, {
    ok: false,
    note: 'kernel-lane paths outside the R3-05 review: src/server/kernel/other.ts',
  })
})

test('type-only emit-equivalent and dead-export-deletion kernel files pass (c53-w0-k1 tenancy-visibility.ts)', t => {
  assert.deepEqual(checker(t)([FMT, TYPE_ONLY, DEAD]), { ok: true, note: '' })
})

test('dead-export deletion entries without the checker `{ file, exports }` shape stay uncovered (fail closed)', t => {
  assert.deepEqual(checker(t)([DEAD, MALFORMED]), {
    ok: false,
    note: `kernel-lane paths outside the R3-05 review: ${MALFORMED}`,
  })
})
