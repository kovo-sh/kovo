/**
 * Merge train R3-05 kernel review: format-equivalent kernel files (stripped by check-kernel-review into
 * `formatEquivalentFiles`) count as reviewed; kernel-lane paths in neither list still fail closed.
 * Real child processes against a fake checker script on disk.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'

const FMT = 'src/server/kernel/formatted.ts'

function checker(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mt-kr-fmt-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const script = join(dir, 'check-kernel-review.mjs')
  writeFileSync(
    script,
    `import { fileURLToPath } from 'node:url'
export function loadConfirmationKernelManifest() { return { files: [] } }
export function checkKernelReviewRepo() {
  return { ok: true, kernelFilesTouched: [], formatEquivalentFiles: [${JSON.stringify(FMT)}], violations: [] }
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
