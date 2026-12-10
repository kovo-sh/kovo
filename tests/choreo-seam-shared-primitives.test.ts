/**
 * Auto-choreography reuses the shared baseline helpers (`ID_KEY_RE`, `norm`, `orderByEntityFitness`) and one
 * `DELETE_OP_RE`; the never-wired live choreography seam (route-catalog witness selection) stays deleted.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { orderByEntityFitness } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { DELETE_OP_RE } from '../src/server/verify/inline/priv-control-reuse.ts'
import * as choreo from '../src/server/verify/inline/verify-auto-choreograph.ts'

const src = (rel: string): string =>
  readFileSync(new URL(`../src/server/verify/inline/${rel}`, import.meta.url), 'utf8')

test('orderByEntityFitness: shared entity-token overlap first, ties keep input order', () => {
  const paths = ['/api/billing', '/api/projects/archive', '/api/users', '/api/projects/members']
  assert.deepEqual(
    orderByEntityFitness(paths, '/api/projects/123/members', p => p),
    ['/api/projects/members', '/api/projects/archive', '/api/billing', '/api/users'],
  )
  assert.deepEqual(
    orderByEntityFitness(paths, '/api/v1', p => p),
    paths,
  )
})

test('DELETE_OP_RE: one shared delete-operation matcher', () => {
  for (const op of ['items.delete', 'POST /items/remove', 'purge'])
    assert.ok(DELETE_OP_RE.test(op), op)
  for (const op of ['items.deleted_at', 'POST /removals', 'list'])
    assert.ok(!DELETE_OP_RE.test(op), op)
})

test('verify-auto-choreograph: dead live seam stays deleted and no local regex/norm copies drift', () => {
  const mod: Record<string, unknown> = choreo
  for (const dead of ['selectLiveWitnessCandidates', 'witnessAffordance'])
    assert.equal(mod[dead], undefined, dead)
  const auto = src('verify-auto-choreograph.ts'),
    reuse = src('priv-control-reuse.ts')
  assert.doesNotMatch(auto, /createLiveChoreographySeam|const (?:ID_KEY_RE|DELETE_OP_RE) =/)
  assert.doesNotMatch(reuse, /const norm =/)
})
