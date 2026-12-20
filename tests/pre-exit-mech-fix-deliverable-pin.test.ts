/**
 * A test the brief's Deliverable Check pins is left out of the pre-exit fixer's actions entirely: no
 * `test_rename_needed`, so no "Rename <pinned> -> ..." repair line that would then fail DELIVERABLE_MISSING.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  formatPreExitMechanicalFix,
  runPreExitMechanicalFixer,
} from '../scripts/lib/pre-exit-mechanical-fixer.mts'

const PINNED = 'tests/zq9-pinned-map.test.ts'

test('a Deliverable-Check-pinned ticket test yields no action and no repair line', t => {
  const wt = mkdtempSync(join(tmpdir(), 'pre-exit-pin-'))
  t.after(() => rmSync(wt, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', args, {
      cwd: wt,
      encoding: 'utf8',
      env: { ...process.env, GIT_DIR: undefined, GIT_WORK_TREE: undefined, GIT_INDEX_FILE: undefined },
    }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.email', 't@example.invalid')
  git('config', 'user.name', 't')
  git('config', 'commit.gpgsign', 'false')
  writeFileSync(join(wt, 'README'), 'x\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  mkdirSync(join(wt, 'tests'))
  writeFileSync(join(wt, PINNED), 'export {}\n')
  git('add', '.')
  git('commit', '-q', '-m', 'add pinned test')

  const r = runPreExitMechanicalFixer({ worktree: wt, base, pinned: new Set([PINNED]) })
  const rename = r.actions.filter(a => a.kind === 'test_renamed' || a.kind === 'test_rename_needed')
  assert.deepEqual(rename, [], JSON.stringify(r.actions))
  assert.ok(!(r.repairBrief ?? '').includes(PINNED), r.repairBrief ?? '')
  assert.ok(!formatPreExitMechanicalFix(r).some(l => l.includes(PINNED)))
  assert.ok(existsSync(join(wt, PINNED)), 'the pinned test stays in place')
})
