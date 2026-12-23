/**
 * c60-ebbb1d7765: `scripts/static-invariants/no-bare-ok-in-protocol-state.mts` reports EXACTLY the `// bare`-marked lines
 * of its violating fixture (each bare 2xx read class: calls, callback references, import / const / destructured aliases,
 * the widened reader names, `'ok'` / 2xx set membership, raw numeric status ranges), so one class cannot regress behind
 * another (the shared runner only asserts >= 1 violation). The clean fixture and the live checkout report none.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-bare-ok-in-protocol-state.mts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const scratch = mkdtempSync(join(tmpdir(), 'kovo-no-bare-ok-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function tree(name: string, files: FixtureFiles): string {
  const root = join(scratch, name)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

/** `rel:line` of every `// bare`-marked fixture line. */
const marked = (files: FixtureFiles): string[] =>
  Object.entries(files).flatMap(([rel, text]) =>
    text.split('\n').flatMap((l, i) => (l.includes('// bare') ? [`${rel}:${i + 1}`] : [])),
  )
const flagged = (root: string): string[] =>
  invariant.check(createRepoContext(root)).map(v => v.slice(0, v.indexOf(' ')))

describe('no-bare-ok-in-protocol-state', () => {
  test('the violating fixture reports exactly its marked lines', () => {
    const files = invariant.fixtures.violating
    const want = marked(files).sort()
    assert.ok(want.length > 0, 'the violating fixture marks no lines')
    assert.deepEqual(flagged(tree('violating', files)).sort(), want)
  })

  test('the clean fixture (other families, docs, strings, keys, non-2xx sets) reports none', () => {
    assert.deepEqual(flagged(tree('clean', invariant.fixtures.clean)), [])
  })

  test('the live checkout holds', () => {
    assert.deepEqual(invariant.check(createRepoContext(REPO)), [])
  })
})
