/**
 * What is left of state-change authorization once the model judge, durable leases and non-lab environments are gone:
 * the structural host floor, the local-lab rule, and the read-only refusal of every stored non-lab run.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  computeHostApprovalRiskFloor,
  detectMultipartRequest,
  evaluateTier3Approval,
  MAX_KEYWORD_SCAN_CHARS,
} from '../src/server/boundary/transport/approval-judge.ts'
import { classifyRequestMutation } from '../src/server/boundary/transport/request-admission.ts'
import { canonicalJson } from '../src/server/core/json/canonical-json.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { environmentModes, evaluateScopeRequest } from '../src/server/core/scope/policy.ts'
import { tier3ApprovalInput } from './helpers/tier3-approval-input.ts'

const LAB = requireCanonicalOrigin('http://localhost:3000')
const PUBLIC = requireCanonicalOrigin('https://app.example.test')
const JSON_TYPE = { 'content-type': 'application/json' }

type FloorInput = Parameters<typeof computeHostApprovalRiskFloor>[0]

describe('the structural host floor', () => {
  const plain: FloorInput = {
    ...{ method: 'POST', pathAndQuery: '/api/items', bodyPreview: '{"a":1}', headers: JSON_TYPE },
    mutationKind: 'http_mutation',
  }
  const HIGH: Readonly<Record<string, Partial<FloorInput>>> = {
    'a DELETE': { method: 'DELETE' },
    'an exec proof': { isRceProof: true },
    'a race burst': { isRaceBurst: true },
    'a compressed body, by flag': { hasCompressedBody: true },
    'a compressed body, by header': { headers: { ...JSON_TYPE, 'Content-Encoding': 'gzip' } },
    'a body over the scan cap': { bodyPreview: 'x'.repeat(MAX_KEYWORD_SCAN_CHARS + 1) },
    'a multipart upload': { hasMultipart: true },
    'a multipart body without a boundary': { headers: { 'content-type': 'multipart/form-data' } },
    'a method override': { hasMethodOverride: true },
    'a method override header': { headers: { ...JSON_TYPE, 'X-HTTP-Method-Override': 'DELETE' } },
  }
  for (const [name, over] of Object.entries(HIGH))
    test(`${name} is high`, () =>
      assert.equal(computeHostApprovalRiskFloor({ ...plain, ...over }), 'high'))
  test('the plain write they all start from is low', () =>
    assert.equal(computeHostApprovalRiskFloor(plain), 'low'))

  test('a repeated GraphQL query key is a write, never a read', () => {
    const { kind } = classifyRequestMutation({
      ...{ origin: PUBLIC, method: 'POST', pathAndQuery: '/graphql', headers: JSON_TYPE },
      body: '{"query":"query V { viewer { id } }","query":"mutation { deleteAccount }"}',
      confirmedGraphqlEndpoints: ['/graphql'],
    })
    assert.notEqual(kind, 'graphql_readonly_query')
    assert.notEqual(computeHostApprovalRiskFloor({ ...plain, mutationKind: kind }), 'low')
  })

  test('multipart is read off the declared type, the flag or the body itself', () => {
    const typed = (type: string) => detectMultipartRequest({ headers: { 'content-type': type } })
    assert.equal(typed('multipart/form-data; boundary=b'), 'multipart')
    assert.equal(typed('multipart/form-data'), 'malformed_multipart')
    assert.equal(typed('multipart/form-data; boundary=""'), 'malformed_multipart')
    assert.equal(typed('application/json'), 'none')
    assert.equal(detectMultipartRequest({ hasMultipart: true }), 'multipart')
    const part = '--b\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--b--\r\n'
    assert.equal(detectMultipartRequest({ bodyPreview: part }), 'multipart')
  })
})

describe('the run-actor approval seam', () => {
  const ask = (over: Partial<Parameters<typeof tier3ApprovalInput>[0]>) =>
    evaluateTier3Approval(
      tier3ApprovalInput({ policy: 'auto_review', origin: LAB, environment: 'local-lab', ...over }),
    )

  test('approves a lab address of a lab project', () => {
    for (const policy of ['auto_review', 'yolo'] as const) {
      const verdict = ask({ policy, isRceProof: true })
      assert.equal(verdict.decision, 'approve')
      assert.equal(verdict.decidedBy, 'auto-review:local-lab')
      assert.equal(verdict.hostFloor, 'high')
    }
  })

  test('asks the operator about everything else, and no lease or policy answers for them', () => {
    for (const over of [
      { policy: 'strict' },
      { environment: 'public' },
      { origin: PUBLIC },
      { origin: PUBLIC, policy: 'yolo' },
      { origin: PUBLIC, leaseAuthorizes: () => true },
      { origin: requireCanonicalOrigin('http://169.254.169.254') },
      { origin: requireCanonicalOrigin('http://10.1.2.3:3000') },
    ] as const) {
      const verdict = ask(over)
      assert.equal(verdict.decision, 'escalate_human', JSON.stringify(over))
      assert.equal(verdict.decidedBy, 'operator')
      assert.equal(verdict.riskLevel, 'medium')
    }
    assert.equal(ask({ policy: 'strict', isRceProof: true }).riskLevel, 'high')
  })
})

test('only ephemeral_lab may change state; every other stored mode reads and nothing more', () => {
  for (const mode of environmentModes) {
    const sent = (method: string) =>
      evaluateScopeRequest(
        { mode, targetOrigins: [LAB], routeDenylist: [] },
        { origin: LAB, method, pathAndQuery: '/api/items/1' },
      )
    assert.equal(sent('GET').allowed, true, mode)
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const code = mode === 'ephemeral_lab' ? 'allowed' : 'readonly_environment'
      assert.equal(sent(method).code, code, `${mode}: ${method}`)
    }
  }
})

test('canonicalJson keeps the exact bytes receipts are signed over', () => {
  const value = {
    ...{ b: [1, undefined, { z: null, a: 'é"\\\n' }], a: { y: 1.5, x: -0, skip: undefined } },
    ...{ B: true, '10': 'ten', '9': 'nine', '': '' },
  }
  assert.equal(
    canonicalJson(value),
    '{"":"","10":"ten","9":"nine","B":true,"a":{"x":0,"y":1.5},"b":[1,null,{"a":"é\\"\\\\\\n","z":null}]}',
  )
  assert.equal(canonicalJson(null), 'null')
  assert.equal(canonicalJson([]), '[]')
  assert.equal(canonicalJson('s'), '"s"')
})
