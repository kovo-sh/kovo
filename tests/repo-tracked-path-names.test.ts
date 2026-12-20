/**
 * Tracked path names stay portable: no control character anywhere in a tracked path (.NET Framework's ZipArchive
 * throws on one, so the Windows installer cannot read GitHub's source zip), and no root-level name starting with '-'
 * (a stray shell argument such as `-c` or `-e` committed by accident). Runs `git ls-files -z` on this repo and on a
 * temp fixture repo that holds such names.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const CONTROL_CHAR = /[\u0000-\u001f\u007f]/u

function badTrackedPaths(cwd: string): string[] {
  const out = execFileSync('git', ['ls-files', '-z'], { cwd, encoding: 'utf8', maxBuffer: 1 << 28 })
  return out
    .split('\0')
    .filter(path => path !== '')
    .filter(path => CONTROL_CHAR.test(path) || (!path.includes('/') && path.startsWith('-')))
}

test('no tracked path has a control character or a root-level name starting with "-"', () => {
  assert.deepEqual(badTrackedPaths(ROOT), [])
})

test('the guard flags a fixture repo with a control-character path and root "-" names', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-path-names-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'pipe' })
  git('init', '-q')
  for (const name of ['-c', 'import os\nprint(1)', 'ok.txt']) writeFileSync(join(dir, name), '')
  git('add', '--', '.')
  assert.deepEqual(badTrackedPaths(dir).sort(), ['-c', 'import os\nprint(1)'])
})
