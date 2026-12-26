/**
 * P1 candidate 5: an acquittal of one sealed access-control review settles only the question it argued. A cross-tenant
 * review (`bola`) and a same-tenant role review (`intra_tenant_rbac`) are one contract about different actors, so one
 * never answers the other; a class whose route names no actor pairing (an untagged claim) still meets either. The
 * end-to-end Tier 2 pass is pinned in `tests/sa-w4-phase2-contract-dedup.test.ts` (F-10 A).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  answersQuestion,
  reviewTermsOf,
  reviewedQuestionOf,
  settledQuestionOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'

const actorOf = (vulnClass: string) => reviewTermsOf(reviewedQuestionOf(vulnClass)).actor

const answers = (settled: string, claimed: string): boolean =>
  answersQuestion(settledQuestionOf(settled), settledQuestionOf(claimed))

test('actor scope comes from the oracle route pairing, aliases included', () => {
  for (const c of ['bola', 'idor', 'cross_tenant_read', 'cross_tenant_write'])
    assert.equal(actorOf(c), 'cross_tenant', c)
  for (const c of ['intra_tenant_rbac', 'bfla', 'role_escalation'])
    assert.equal(actorOf(c), 'same_tenant', c)
  for (const c of ['unspecified', 'missing_authentication', 'query_differential'])
    assert.equal(actorOf(c), 'unscoped', c)
})

test('a cross-tenant review never answers a same-tenant role question, either way round', () => {
  assert.equal(answers('bola', 'intra_tenant_rbac'), false)
  assert.equal(answers('bola', 'bfla'), false)
  assert.equal(answers('intra_tenant_rbac', 'bola'), false)
  // Control: the same actors on one contract are one question.
  assert.equal(answers('bola', 'idor'), true)
  assert.equal(answers('intra_tenant_rbac', 'bfla'), true)
})

test('an unscoped access-control claim meets either review; another contract meets none', () => {
  assert.equal(answers('bola', 'unspecified'), true)
  assert.equal(answers('intra_tenant_rbac', 'unspecified'), true)
  assert.equal(answers('bola', 'query_differential'), false)
})
