/**
 * Which convicted disclosures share a root cause (`disclosure-root-cause.ts`). The run close that folds them is driven for
 * real in `pass1-p0-t2-witness-claim-binding.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canonicalRouteKeyOf } from '../src/server/core/url/lead-operation-key.ts'
import { disclosureRootCauseOf } from '../src/server/verify/policy-corroboration/disclosure-root-cause.ts'
import {
  settledQuestionOf,
  type ReviewQuestion,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import type { JudgedAssessment } from '../src/server/verify/policy-corroboration/verdict.ts'

const SPAN = { path: 'src/load.js', startLine: 1, endLine: 2, spanSha256: 'ab' }
const CROSS_TENANT = settledQuestionOf('bola')

/** The root cause of one operation that shows the one mint through the one shared loader. */
const causeOf = (operationKey: string, question: ReviewQuestion = CROSS_TENANT): string =>
  disclosureRootCauseOf(
    { lead: { origin: 'https://app-a.test', operationKey }, question, disclosedMintSeal: 'seal' },
    { citedSpans: [SPAN] } as unknown as Pick<JudgedAssessment, 'citedSpans'>,
    [{ role: 'unguarded_path' }],
  )

const rest = (method: string, path: string): string =>
  canonicalRouteKeyOf(method, path, { kind: 'rest' })
const call = (method: string, opId: string): string =>
  canonicalRouteKeyOf(method, '/graphql', { kind: 'multiplexed', opId })

test('two methods of one route, or of one protocol operation, share a root cause', () => {
  assert.notEqual(causeOf(rest('GET', '/records/7')), 'none')
  assert.equal(causeOf(rest('GET', '/records/7')), causeOf(rest('POST', '/records/7')))
  assert.equal(causeOf(call('GET', 'gql:query:note')), causeOf(call('POST', 'gql:query:note')))
})

test('TWIN: another route or protocol operation behind the same loader has its own', () => {
  const causes = [
    rest('GET', '/records/7'),
    rest('POST', '/records/7/export'),
    rest('POST', '/records'),
    call('GET', 'gql:query:note'),
    call('POST', 'gql:query:notes'),
  ].map(key => causeOf(key))
  assert.equal(new Set(causes).size, causes.length)
})

test('TWIN: a cross-tenant, a same-tenant and an unscoped question each have their own', () => {
  const causes = (['cross_tenant', 'same_tenant', 'unscoped'] as const).map(actor =>
    causeOf(rest('GET', '/records/7'), { kind: 'access_control', actor }),
  )
  assert.equal(new Set(causes).size, causes.length)
})

test('an operation the host could not decode is known by its own lead alone', () => {
  for (const method of ['GET', 'POST'])
    assert.equal(causeOf(canonicalRouteKeyOf(method, '/graphql', { kind: 'undecoded' })), 'none')
})
