/**
 * Every planted shape of an absent or admit-all page guard is reported by `egress-admit-forward-required`, each on its
 * own file (the runner's generic negative control only needs one violation), and a guard that decides is not.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/egress-admit-forward-required.mts'

test('each planted guard shape is a violation of its own file; the clean tree has none', t => {
  const violationsOf = (files: FixtureFiles): readonly string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-admit-all-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text)
    }
    return invariant.check(createRepoContext(root))
  }
  const { clean, violating } = invariant.fixtures
  assert.deepEqual(violationsOf(clean), [])
  const found = violationsOf(violating)
  const planted = Object.keys(violating).filter(file => file.includes('planted'))
  assert.equal(planted.length, 6)
  for (const file of planted)
    assert.equal(
      found.filter(v => v.startsWith(`${file}:`)).length,
      1,
      `${file}: ${found.join(' | ')}`,
    )
})
