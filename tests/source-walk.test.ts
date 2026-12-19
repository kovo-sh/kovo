/**
 * Shared static-check walker (`scripts/lib/source-walk.ts`, BL07-11): one traversal policy for every caller.
 * Pins extension filtering (suffix match, so `.d.ts` rides with `.ts`), symlinks never followed or returned,
 * sorted absolute output, and fail-closed readdir errors (missing root, unreadable subdirectory). The two
 * markdown checks that adopted it surface an unreadable tree as a FAIL rather than a partial PASS.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { checkAgentDocsTags } from '../scripts/check-agent-docs-tags.ts'
import { checkSkillReadLimits } from '../scripts/check-skill-read-limits.ts'
import { walkFiles } from '../scripts/lib/source-walk.ts'

const IS_ROOT = typeof process.getuid === 'function' && process.getuid() === 0

function fixture(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'source-walk-'))
  t.after(() => {
    chmodSync(join(root, 'locked'), 0o755)
    rmSync(root, { recursive: true, force: true })
  })
  mkdirSync(join(root, 'src', 'nested'), { recursive: true })
  mkdirSync(join(root, 'locked'))
  mkdirSync(join(root, 'outside'))
  for (const name of [
    'a.ts',
    'a.mts',
    'a.tsx',
    'a.d.ts',
    'a.d.mts',
    'a.test.ts',
    'a.md',
    'a.mjs',
  ]) {
    writeFileSync(join(root, 'src', name), '')
  }
  writeFileSync(join(root, 'src', 'nested', 'b.ts'), '')
  writeFileSync(join(root, 'outside', 'c.ts'), '')
  symlinkSync(join(root, 'src', 'a.ts'), join(root, 'src', 'link.ts'))
  symlinkSync(join(root, 'outside'), join(root, 'src', 'linked-dir'))
  return root
}

test('walkFiles: suffix-filtered regular files, sorted, symlinks skipped', t => {
  const root = fixture(t)
  const rel = (paths: string[]): string[] => paths.map(p => p.slice(root.length + 1))
  assert.deepEqual(rel(walkFiles(join(root, 'src'), { exts: ['.ts', '.mts', '.tsx'] })), [
    'src/a.d.mts',
    'src/a.d.ts',
    'src/a.mts',
    'src/a.test.ts',
    'src/a.ts',
    'src/a.tsx',
    'src/nested/b.ts',
  ])
  assert.deepEqual(rel(walkFiles(join(root, 'src'), { exts: ['.md'] })), ['src/a.md'])
})

test('walkFiles: missing root throws ENOENT (callers decide whether absence is allowed)', t => {
  const root = fixture(t)
  assert.throws(() => walkFiles(join(root, 'nope'), { exts: ['.ts'] }), { code: 'ENOENT' })
})

test(
  'walkFiles: unreadable subdirectory throws instead of returning a partial scan',
  { skip: IS_ROOT },
  t => {
    const root = fixture(t)
    writeFileSync(join(root, 'locked', 'x.md'), '')
    chmodSync(join(root, 'locked'), 0o000)
    assert.throws(() => walkFiles(root, { exts: ['.ts'] }), { code: 'EACCES' })
  },
)

test('markdown checks fail closed on an unreadable .agents subtree', { skip: IS_ROOT }, t => {
  const root = mkdtempSync(join(tmpdir(), 'source-walk-docs-'))
  const locked = join(root, '.agents', 'skills', 'locked')
  t.after(() => {
    chmodSync(locked, 0o755)
    rmSync(root, { recursive: true, force: true })
  })
  mkdirSync(locked, { recursive: true })
  writeFileSync(join(root, 'AGENTS.md'), '# ok\n')
  writeFileSync(join(root, '.agents', 'skills', 'SKILL.md'), '# ok\n')
  chmodSync(locked, 0o000)
  const tags = checkAgentDocsTags(root)
  assert.equal(tags.ok, false)
  assert.match(tags.errors.join('\n'), /cannot read .*\.agents: .*EACCES/)
  const limits = checkSkillReadLimits(root)
  assert.equal(limits.ok, false)
  assert.match(limits.errors.join('\n'), /cannot read .*skills: .*EACCES/)
})
