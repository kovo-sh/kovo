/**
 * C60 evidence-binding (BH88): the `operation` requirement over transcript steps reads the request-target the way
 * `EvidenceView.decodedOperation` reads it. A repeated decoded query key, a second `?` or an
 * undecodable escape leaves the operation unobserved (the codec's last-wins fold may hide what a first-wins server
 * routed on); a target that reads one way still binds.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import { assessDecodedValue } from '../src/server/kernel/evidence-view/types.ts'
import {
  bindEvidence,
  entryOperationRequirement,
  operationBindingSuffix,
  type RecordedStepEntry,
} from '../src/server/kernel/support/evidence-binding.ts'

const ORIGIN = 'http://app.test'
const AUDIT = encodeURIComponent('query AuditLog { auditLog { id } }')
const STATUS = encodeURIComponent('query PublicStatus { status }')

const step = (pathAndQuery: string): RecordedStepEntry => ({
  origin: ORIGIN,
  step: { method: 'GET', pathAndQuery, requestHeaders: {} },
})
const entrySuffix = (claim: string, citation: string) =>
  operationBindingSuffix(bindEvidence([entryOperationRequirement(step(claim), step(citation))]))

/** The sealed view's own reading of one GET target (the rule the requirements mirror). */
function viewReading(pathAndQuery: string): string {
  const view = sealOfflineSnapshotForTests([
    {
      exchangeId: 'x',
      epoch: { id: 'c60-evidence-binding' },
      seq: 1,
      sent: null,
      done: null,
      target: pathAndQuery,
      status: 200,
      responseBody: { kind: 'absent' },
      request: { origin: ORIGIN, method: 'GET', headers: {}, attestedAuthHeaders: [], body: null },
    },
  ])
  const ref = view.ref('x')
  assert.ok(!('kind' in ref))
  const decoded = assessDecodedValue(view.decodedOperation(ref))
  return decoded.kind === 'decoded' ? 'decoded' : decoded.suffix
}

const control = `/graphql?query=${AUDIT}`
const ambiguous: readonly (readonly [string, string, string])[] = [
  [
    'public document first, audit last',
    `/graphql?query=${STATUS}&query=${AUDIT}`,
    'query_duplicate_key',
  ],
  [
    'audit first, public document last',
    `/graphql?query=${AUDIT}&query=${STATUS}`,
    'query_duplicate_key',
  ],
  [
    'percent-encoded alias of the key',
    `/graphql?query=${STATUS}&%71uery=${AUDIT}`,
    'query_duplicate_key',
  ],
  ['second question mark', `/graphql?query=${AUDIT}?query=${STATUS}`, 'query_second_question_mark'],
  ['undecodable escape', `/graphql?query=${AUDIT}&x=%zz`, 'query_undecodable'],
]

describe('BH88 repeated-key request-target fails the operation dimension closed', () => {
  for (const [name, target, viewSuffix] of ambiguous) {
    test(`${name}: unobserved on transcript steps, as in the view`, () => {
      assert.equal(viewReading(target), viewSuffix)
      assert.equal(entrySuffix(control, target), 'operation_unobserved')
      assert.equal(entrySuffix(target, control), 'operation_unobserved')
    })
  }

  test('an identical repeated-key target on both sides still never binds', () => {
    const target = `/graphql?query=${STATUS}&query=${AUDIT}`
    assert.equal(entrySuffix(target, target), 'operation_unobserved')
  })

  test('a repeated key on a REST target is unobserved too (one rule for every transport)', () => {
    assert.equal(entrySuffix('/api/items?id=1', '/api/items?id=1&id=2'), 'operation_unobserved')
  })
})

describe('targets that read one way keep binding', () => {
  test('one GraphQL GET document binds to itself', () => {
    assert.equal(viewReading(control), 'decoded')
    assert.equal(entrySuffix(control, control), null)
  })

  test('a different GraphQL document is a contradiction, not a gap', () => {
    assert.equal(entrySuffix(control, `/graphql?query=${STATUS}`), 'operation_unbound')
  })

  test('REST targets with distinct query keys bind on method and path template', () => {
    assert.equal(entrySuffix('/api/items?id=1&page=2', '/api/items?page=3&id=4'), null)
    assert.equal(entrySuffix('/api/items', '/api/items?sort=asc'), null)
  })

  test('a step without pathAndQuery reads its route', () => {
    const routeOnly: RecordedStepEntry = {
      origin: ORIGIN,
      step: { method: 'GET', route: `/graphql?query=${STATUS}&query=${AUDIT}`, requestHeaders: {} },
    }
    const bound = bindEvidence([entryOperationRequirement(routeOnly, step(control))])
    assert.equal(operationBindingSuffix(bound), 'operation_unobserved')
  })
})
