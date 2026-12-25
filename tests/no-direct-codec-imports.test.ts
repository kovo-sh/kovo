/**
 * scripts/static-invariants/no-direct-codec-imports.mts: every module-edge syntax is caught by line, the protocol layer
 * and non-edges stay legal, and this checkout has no direct codec import outside `src/server/protocol/`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-direct-codec-imports.mts'

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles): string[] {
  const root = mkdtempSync(join(tmpdir(), 'no-direct-codec-imports-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return [...invariant.check(createRepoContext(root))]
}

test('each module-edge syntax is one violation; the clean fixture has none', t => {
  const lines = check(t, invariant.fixtures.violating).map(v => v.split(' ', 1)[0]!.split(':')[1])
  assert.deepEqual(lines, ['1', '2', '3', '4', '5'])
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('a kernel file importing a codec is a violation like any other caller', t => {
  const rel = 'src/server/kernel/oracles/new-oracle.ts'
  const found = check(t, { [rel]: "import { x } from '../../protocol/codecs/rest.ts'\n" })
  assert.equal(found.length, 1)
  assert.match(found[0]!, /new-oracle\.ts:1 imports src\/server\/protocol\/codecs\/rest\.ts/)
})

test('this checkout imports codecs only inside the protocol layer', () => {
  const root = fileURLToPath(new URL('..', import.meta.url))
  assert.deepEqual([...invariant.check(createRepoContext(root))], [])
})
