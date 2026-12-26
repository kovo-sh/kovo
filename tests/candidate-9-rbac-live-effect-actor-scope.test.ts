/**
 * Candidate 9: a sealed native RBAC review persists under its route's `sealedAs` label (`access_control`), which no
 * route names as canonical or alias. Its actor scope must still come from the route sealing under it (same-tenant
 * role), so its live effect never answers, and never drops, a cross-tenant source lead on the same operation.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  answersQuestion,
  reviewTermsOf,
  reviewedQuestionOf,
  settledQuestionOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'

const actorOf = (vulnClass: string) => reviewTermsOf(reviewedQuestionOf(vulnClass)).actor

test('a native RBAC capsule label reads the same-tenant pairing of the route sealing under it', () => {
  assert.deepEqual(reviewedQuestionOf('access_control'), {
    kind: 'access_control',
    actor: 'same_tenant',
  })
  assert.equal(
    answersQuestion(reviewedQuestionOf('access_control'), reviewedQuestionOf('bola')),
    false,
  )
  assert.equal(
    answersQuestion(reviewedQuestionOf('access_control'), reviewedQuestionOf('cross_tenant_read')),
    false,
  )
  // Control: the same role question, and an unscoped claim, are still answered.
  assert.equal(
    answersQuestion(reviewedQuestionOf('access_control'), reviewedQuestionOf('intra_tenant_rbac')),
    true,
  )
  assert.equal(
    answersQuestion(reviewedQuestionOf('access_control'), settledQuestionOf('unspecified')),
    true,
  )
})

test('every sealed label carries the actor scope of the routes sealing under it', () => {
  const byLabel = new Map<string, Set<string>>()
  for (const r of describeOracles()) {
    const scopes = byLabel.get(r.spec.sealedAs) ?? new Set<string>()
    scopes.add(actorOf(r.canonical))
    byLabel.set(r.spec.sealedAs, scopes)
  }
  for (const [label, scopes] of byLabel) {
    const expected = scopes.size === 1 ? [...scopes][0] : 'unscoped'
    assert.equal(actorOf(label), expected, label)
  }
})

test('a label no route names or seals under stays unscoped', () => {
  assert.equal(actorOf('causal_authz'), 'unscoped')
  assert.equal(actorOf('matrix_sweep'), 'unscoped')
})
