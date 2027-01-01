/**
 * Which changed test makes a diff a kernel change, decided in one place for every caller of the picker
 * (`test-impact.ts`): an edited or deleted kernel test does, as a kernel file does, while a brand-new one is just a changed
 * test. It needs Git: a test that loses its `@kernel` tag in this diff still counts.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { isKernelOrCriticalTestFile, parseTestFileTags } from '../test-tiers.ts'
import { inBaseTree, type ChangeBase } from './test-impact-parity-routes.ts'

const KERNEL_NAME_RE = /(?:^|[/-])kernel(?:[./-]|$)/
export const TEST_FILE_RE = /^tests\/.+\.test\.ts$/

/** A changed test's text in the working tree, the base, HEAD and the index (where it exists). */
function testVersions(root: string, file: string, baseRef: string): string[] {
  const out = existsSync(join(root, file)) ? [readFileSync(join(root, file), 'utf8')] : []
  for (const rev of [`${baseRef}:${file}`, `HEAD:${file}`, `:${file}`]) {
    try {
      out.push(
        execFileSync('git', ['show', rev], {
          cwd: root,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }),
      )
    } catch {
      // Absent in that tree/index: nothing to inspect there.
    }
  }
  return out
}

/** The first changed test that is a kernel test by name or tag, in any version, and no new file. `unknown` base: none. */
export const editedKernelTest = (
  root: string,
  changedFiles: readonly string[],
  base: ChangeBase,
): string | undefined =>
  base.kind === 'unknown'
    ? undefined
    : changedFiles.find(
        f =>
          TEST_FILE_RE.test(f) &&
          (isKernelOrCriticalTestFile(f) ||
            KERNEL_NAME_RE.test(f) ||
            testVersions(root, f, base.ref).some(text => parseTestFileTags(text).kernel)) &&
          inBaseTree(root, f, base.ref) !== false,
      )
