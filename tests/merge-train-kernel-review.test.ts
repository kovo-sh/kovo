/**
 * Merge train R3-05 kernel review: format-equivalent and type-only emit-equivalent kernel files (stripped by
 * check-kernel-review into `formatEquivalentFiles` / `typeOnlyEquivalentFiles`) count as reviewed; kernel-lane
 * paths in none of the lists still fail closed.
 * Real child processes against a fake checker script on disk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'

const FMT = 'src/server/kernel/formatted.ts'
const TYPE_ONLY = 'src/server/kernel/type-only.ts'

function checker(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-kr-fmt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const script = join(dir, 'check-kernel-review.mjs')
  writeFileSync(
    script,
    `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() {
  return { ok: true, kernelFilesTouched: [], formatEquivalentFiles: [${JSON.stringify(FMT)}],
    typeOnlyEquivalentFiles: [${JSON.stringify(TYPE_ONLY)}], violations: [] }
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

test('type-only emit-equivalent kernel files pass the train kernel review', t => {
  assert.deepEqual(checker(t)([FMT, TYPE_ONLY]), { ok: true, note: '' })
})

test('kernel-lane path absent from touched and equivalence lists fails closed', t => {
  const res = checker(t)([FMT, TYPE_ONLY, 'src/server/kernel/other.ts'])
  assert.deepEqual(res, {
    ok: false,
    note: 'kernel-lane paths outside the R3-05 review: src/server/kernel/other.ts',
  })
})
