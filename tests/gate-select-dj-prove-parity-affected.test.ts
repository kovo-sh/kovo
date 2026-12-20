/**
 * The gate graph selector (`selectGraphTests` over `computeImpactedTests`) runs the DJ-PROVE cross-oracle parity shard
 * family (`tests/dj-prove-cross-oracle-parity-shard-<k>.test.ts`, ~200 CPU-s) only when a change can affect it: its
 * static import closure (e.g. the generated oracle index) or the replayed corpus `tests/parity/corpus/**`. An unrelated
 * scripts or test-file change selects none of the shards (they used to list `tests/`, so any test-file change selected
 * all of them). Real repo, real selector: the expected shards are the fast-test universe's shard files.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { selectGraphTests } from '../scripts/lib/gate-graph-select.mts'
import { listFastTests } from '../scripts/lib/test-impact.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SHARD = /^tests\/dj-prove-cross-oracle-parity-shard-(0|[1-9][0-9]*)\.test\.ts$/
const SELF = 'tests/gate-select-dj-prove-parity-affected.test.ts'

/** The shard suites the merge-gate graph lane selects for `changed` (FULL fails the test: it must stay scoped). */
function selectedShards(changed: readonly string[]): readonly string[] {
  const sel = selectGraphTests(ROOT, changed, () => ({ kind: 'scoped', newKernelTests: [] }), {
    kind: 'unknown',
  })
  assert.equal(sel.kind, 'graph', `expected a graph-scoped selection, got FULL: ${sel.reason}`)
  return sel.kind === 'graph' ? sel.selectedTests.filter(t => SHARD.test(t)) : []
}

const allShards = (): readonly string[] =>
  listFastTests(ROOT)
    .universe.filter(t => SHARD.test(t))
    .sort()

test('the shard family exists in the fast-test universe', () => {
  assert.ok(allShards().length > 0, 'no dj-prove cross-oracle parity shard in the fast-test universe')
})

test('an unrelated scripts + test-file change selects no dj-prove parity shard', () => {
  assert.deepEqual(selectedShards(['scripts/lib/arena-scoring.ts', SELF]), [])
})

test('a parity corpus file change selects every shard', () => {
  const corpus = readdirSync(resolve(ROOT, 'tests/parity/corpus'))
    .filter(f => f.endsWith('.json'))
    .sort()[0]
  assert.ok(corpus, 'no tests/parity/corpus/*.json')
  assert.deepEqual([...selectedShards([`tests/parity/corpus/${corpus}`])].sort(), allShards())
})

test("a change in the helper's import closure (the generated oracle index) selects every shard", () => {
  assert.deepEqual(
    [...selectedShards(['src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'])].sort(),
    allShards(),
  )
})
