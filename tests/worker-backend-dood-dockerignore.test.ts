/**
 * `.dockerignore` pin of `scripts/static-invariants/worker-backend-dood.mts` matches whole lines: a longer entry
 * that merely contains a required one (`.github` for `.git`, `.env.example` for `.env*`) never satisfies it.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/worker-backend-dood.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-dood-dockerignore-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let n = 0
function check(dockerignore: string): readonly string[] {
  const root = join(scratch, `t${(n += 1)}`)
  const files: FixtureFiles = { ...invariant.fixtures.clean, '.dockerignore': dockerignore }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

const clean = invariant.fixtures.clean['.dockerignore']!

test('clean .dockerignore (incl. CRLF and padded lines) passes', () => {
  assert.deepEqual(check(clean), [])
  assert.deepEqual(check(clean.replaceAll('\n', '  \r\n')), [])
})

test('a longer entry containing a required one does not satisfy it', () => {
  assert.deepEqual(check(clean.replace('.git\n', '.github\n')), ['.dockerignore is missing .git'])
  assert.deepEqual(check(clean.replace('.env*\n', '.env*.example\n')), [
    '.dockerignore is missing .env*',
  ])
  assert.deepEqual(check(clean.replace('build\n', '# build\n')), ['.dockerignore is missing build'])
})
