/**
 * BH86 (`rejection-tap.ts:toHostExchange:control-not-bound-to-operation`): lead host exchanges carry the decoded
 * protocol operation (shared `decodeProtocolRequest`), so on one GraphQL endpoint a denial of ANOTHER operation never
 * stands in for the rejected operation's anonymous-denial or P1 lower-role witness. Clean twin: denials of the same
 * operation still admit the lead.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  evaluateLeadAdmission,
  type LeadCandidate,
} from '../src/server/verify/leads/lead-admission.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const PERSONAS = new Map([
  ['member_a', { tenantRef: 'tenant-a', privilege: 'member' }],
  ['viewer_a', { tenantRef: 'tenant-a', privilege: 'viewer' }],
])
const DOC = {
  rotate: 'mutation RotateKey { rotateKey(org: "org-a") { id } }',
  archive: 'mutation ArchiveNote { archiveNote(id: "n1") { id } }',
  notes: 'query Notes { notes { id } }',
}

const gql = (
  id: string,
  doc: string,
  persona: string | undefined,
  status: number,
  timestampMs: number,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/graphql',
  ...(persona ? { persona } : {}),
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ query: doc }),
  status,
  timestampMs,
})

function admit(recorded: readonly RecordedRequestExchange[]) {
  const seen: LeadCandidate[] = []
  const tap = createLeadRejectionTap({
    escrow: { observeRejection: c => void seen.push(c) },
    runId: 'run-bh86',
    recordedExchanges: () => recorded,
    personas: PERSONAS,
  })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'unknown_tamper_kind',
    probeExchangeId: 'prb',
    opId: 'gql:mutation:rotateKey',
  })
  assert.equal(seen.length, 1, 'the tap shapes one candidate')
  return {
    candidate: seen[0]!,
    decision: evaluateLeadAdmission({ candidate: seen[0]!, confirmedOperations: [] }),
  }
}

const PROBE = gql('prb', DOC.rotate, 'member_a', 200, 3)

test('BH86: denials of other GraphQL operations on the same endpoint are no witnesses for the rejected one', () => {
  const { candidate, decision } = admit([
    gql('viewer_denied', DOC.archive, 'viewer_a', 403, 1),
    gql('anon_denied', DOC.notes, undefined, 401, 2),
    PROBE,
  ])
  const keyOf = (id: string) => candidate.exchanges.find(e => e.exchangeId === id)?.operationKey
  assert.equal(keyOf('prb'), candidate.operationKey)
  assert.notEqual(keyOf('viewer_denied'), candidate.operationKey)
  assert.notEqual(keyOf('anon_denied'), candidate.operationKey)
  assert.equal(decision.admitted, false)
})

test('BH86 clean twin: same-operation anonymous and lower-role denials still admit the lead', () => {
  const { decision } = admit([
    gql('viewer_denied', DOC.rotate, 'viewer_a', 403, 1),
    gql('anon_denied', DOC.rotate, undefined, 401, 2),
    PROBE,
  ])
  assert.equal(decision.admitted, true)
})
