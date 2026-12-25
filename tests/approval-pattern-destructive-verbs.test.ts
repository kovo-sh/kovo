/**
 * Glued, all-caps, and inflected destructive JSON-RPC verbs fail closed on every consumer of
 * `hasDestructiveActionToken`: admission inspection, the host risk floor, and durable route-lease eligibility.
 * Single-case segments carry no word boundaries, so a leading verb stem escalates; mixed-case segments keep
 * camel tokenization so `ui.dropdownOptions` / `undeleteDraft` stay plain calls.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateLeaseEligibility,
  hasDestructiveActionToken,
} from '../src/server/approval-pattern.ts'
import { computeHostApprovalRiskFloor } from '../src/server/boundary/transport/approval-judge.ts'
import {
  classifyRequestMutation,
  inspectJsonRpcPayload,
} from '../src/server/boundary/transport/request-admission-mutation.ts'

const JSON_CT = { 'content-type': 'application/json' }
const rpc = (method: string) => JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} })

function consumers(method: string) {
  const body = rpc(method)
  const input = {
    origin: requireCanonicalOrigin('https://app.example.test'),
    method: 'POST',
    pathAndQuery: '/rpc',
    body,
    headers: JSON_CT,
  }
  const mutationKind = classifyRequestMutation(input).kind
  return {
    token: hasDestructiveActionToken(method),
    inspection: inspectJsonRpcPayload(body, JSON_CT),
    floor: computeHostApprovalRiskFloor({ ...input, bodyPreview: body, mutationKind }),
    lease: evaluateLeaseEligibility({
      scope: 'route',
      method: 'POST',
      pathAndQuery: '/rpc',
      body,
      headers: JSON_CT,
    }),
  }
}

const DESTRUCTIVE = [
  'deleteuser',
  'removeprunedfunds',
  'DELETEUSER',
  'db.execute',
  'executeSql',
  'dropTable',
  'truncateall',
  'destroy_all',
  'users.deletedRecords',
  'deletingUser',
  'cart.removal',
  'files.droppedBatch',
]

const BENIGN = [
  'getUser',
  'listItems',
  'createItem',
  'ping',
  'updateProfile',
  'createNote',
  'ui.dropdownOptions',
  'undeleteDraft',
  'eth_getBalance',
]

describe('destructive JSON-RPC verbs fail closed', () => {
  for (const method of DESTRUCTIVE) {
    test(`${method} escalates on every consumer`, () => {
      const got = consumers(method)
      assert.equal(got.token, true)
      assert.equal(got.inspection.hasDestructiveMethod, true)
      assert.equal(got.floor, 'high')
      assert.equal(got.lease.eligible, false, got.lease.reason ?? '')
    })
  }
})

describe('benign JSON-RPC verbs stay non-destructive', () => {
  for (const method of BENIGN) {
    test(`${method} stays a plain mutation`, () => {
      const got = consumers(method)
      assert.equal(got.token, false)
      assert.equal(got.inspection.hasDestructiveMethod, false)
      assert.equal(got.floor, 'medium')
      assert.equal(got.lease.eligible, true, got.lease.reason ?? '')
    })
  }
})
