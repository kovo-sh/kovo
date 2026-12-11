/** Shared baseline helper (`orderByEntityFitness`). */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { orderByEntityFitness } from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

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
