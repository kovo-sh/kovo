/**
 * A checkout whose `node_modules` is a link (a merge gate worktree, a second checkout) selects the same tests as one with a
 * real folder: git answers no `check-ignore` question at all when one path leads through a link, and then every test with a
 * directory edge counted as a guard of the whole repository.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { unversionedDirs } from '../scripts/lib/test-impact-guard-rules.mts'

const DIRS = ['node_modules', 'node_modules/a', 'dist', 'tests/cases']

function checkout(t: TestContext, packages: (root: string, real: string) => void): string {
  const root = mkdtempSync(join(tmpdir(), 'linked-packages-'))
  const real = mkdtempSync(join(tmpdir(), 'real-packages-'))
  t.after(() => [root, real].forEach(d => rmSync(d, { recursive: true, force: true })))
  mkdirSync(join(real, 'a'))
  mkdirSync(join(root, 'tests/cases'), { recursive: true })
  writeFileSync(join(root, 'tests/cases/one.json'), '{}')
  writeFileSync(join(root, '.gitignore'), 'node_modules/\ndist/\n')
  execFileSync('git', ['init', '-q', root])
  packages(root, real)
  return root
}

const LAYOUTS: Record<string, (root: string, real: string) => void> = {
  'a real folder': root => mkdirSync(join(root, 'node_modules/a'), { recursive: true }),
  'a link': (root, real) => symlinkSync(real, join(root, 'node_modules')),
  'no packages yet': () => {},
}

for (const [name, packages] of Object.entries(LAYOUTS))
  test(`${name}: only the ignored folders are unversioned`, t => {
    const out = unversionedDirs(checkout(t, packages), DIRS)
    assert.deepEqual([...out].sort(), ['dist', 'node_modules', 'node_modules/a'])
  })
