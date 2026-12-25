/** Every clause of `scripts/static-invariants/no-auth-acquisition-regressions.mts` rejects its own regression. */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-auth-acquisition-regressions.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-auth-regressions-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const HOME = 'src/server/boundary/auth/credential-transport.ts'
const { clean, violating } = invariant.fixtures
let trees = 0

function violations(files: Readonly<Record<string, string>>): readonly string[] {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries({ ...clean, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

for (const [file, text] of Object.entries(violating))
  test(`planted alone, ${file} is one violation`, () => {
    const found = violations({ [file]: text })
    assert.equal(found.length, 1, found.join('\n'))
    assert.ok(found[0]!.startsWith(file), found[0])
  })

const scan = clean[HOME]!
const capped: Readonly<Record<string, string>> = {
  'candidate count': scan.replace('  return out', '  if (out.length > 24) out.pop()\n  return out'),
  'fixed slice': scan.replace('text.slice(i, i + 1)', 'text.slice(0, 4_096)'),
  'early return': scan.replace('  return out', '  if (text === "") return []\n  return out'),
  'loop break': scan.replace('out.push(', 'if (i > 9) break; else out.push('),
  'limit parameter': scan.replace('text: string', 'text: string, limit = 24'),
}
for (const [name, text] of Object.entries(capped))
  test(`a JWT scan capped by a ${name} is a violation`, () => {
    assert.notEqual(text, scan)
    assert.equal(violations({ [HOME]: text }).length, 1)
  })

test('a second JWT scan, and a missing one, are violations', () => {
  assert.equal(violations({ 'src/server/boundary/transport/scan.ts': scan }).length, 1)
  assert.equal(violations({ [HOME]: 'export {}\n' }).length, 1)
})
