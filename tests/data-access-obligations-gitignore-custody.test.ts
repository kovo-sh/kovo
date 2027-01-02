/**
 * Repo source index `.gitignore` custody: the walk opens a `.gitignore` only when it is a regular file within
 * `maxFileBytes` (never a symlink out of the repo, a device, or a directory), counts it against `maxTotalBytes`, and a
 * rejected `.gitignore` keeps the subtree walking without its rules instead of dropping it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { buildRepoSourceIndex } from '../src/server/discovery/repo-walk.ts'
import { resolveDataAccessObligationScanBudgets } from '../src/server/run-safety-budgets.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'gitignore-custody-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const EXTS: ReadonlySet<string> = new Set(['.ts'])
const SOURCES = { 'src/app.ts': 'export const a = 1\n', 'gen/out.ts': 'export const g = 1\n' }
const relsOf = (root: string, budgets = resolveDataAccessObligationScanBudgets()) =>
  buildRepoSourceIndex(root, budgets, { exts: EXTS })

describe('buildRepoSourceIndex .gitignore custody', () => {
  it('applies a regular .gitignore and counts its bytes against the walk total', () => {
    const rules = 'gen/\n'
    const index = relsOf(repo({ ...SOURCES, '.gitignore': rules }))
    assert.deepEqual(
      index.files.map(f => f.rel),
      ['src/app.ts'],
    )
    assert.equal(index.truncated, false)
    assert.equal(index.bytesRead, rules.length + SOURCES['src/app.ts'].length)
  })

  it('never follows a symlinked .gitignore out of the repo and keeps walking the subtree', () => {
    const outside = repo({ 'rules.txt': 'src/\ngen/\n' })
    const root = repo(SOURCES)
    symlinkSync(join(outside, 'rules.txt'), join(root, '.gitignore'))
    const index = relsOf(root)
    assert.deepEqual(index.files.map(f => f.rel).sort(), ['gen/out.ts', 'src/app.ts'])
    assert.equal(index.truncated, false)
  })

  it('a dangling symlink or directory .gitignore does not drop the walk', () => {
    const dangling = repo(SOURCES)
    symlinkSync(join(dangling, 'missing-target'), join(dangling, '.gitignore'))
    const asDir = repo(SOURCES)
    mkdirSync(join(asDir, '.gitignore'))
    for (const root of [dangling, asDir]) {
      const index = relsOf(root)
      assert.deepEqual(index.files.map(f => f.rel).sort(), ['gen/out.ts', 'src/app.ts'])
      assert.equal(index.truncated, false)
    }
  })

  it('an oversize .gitignore is skipped under maxFileBytes and reported, not read', () => {
    const budgets = { ...resolveDataAccessObligationScanBudgets(), maxFileBytes: 64 }
    const index = relsOf(repo({ ...SOURCES, '.gitignore': `gen/\n${'#'.repeat(200)}\n` }), budgets)
    assert.deepEqual(index.files.map(f => f.rel).sort(), ['gen/out.ts', 'src/app.ts'])
    assert.deepEqual(
      index.skipped.map(s => [s.rel, s.reason]),
      [['.gitignore', 'oversize']],
    )
    assert.equal(index.bytesRead, SOURCES['src/app.ts'].length + SOURCES['gen/out.ts'].length)
  })
})
