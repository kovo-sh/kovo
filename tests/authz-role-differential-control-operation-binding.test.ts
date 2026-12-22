// @kernel
/**
 * Role differential vs. denied-control binding (assessAuthorizationImpact → verifyReceipt, bfla).
 *
 * With no declared required role, the same-tenant denied control that sets `roleDifferential` is picked by
 * route template only. A higher-role peer's denial is evidence that the probe's operation is role-restricted
 * only when it is the probe's own method on the probe's exact object (the `isBoundPeerDenial` contract). A
 * denial of another verb, or of a sibling object on the same template, must not promote a lower role's
 * in-policy write to a verified vertical differential. The clean twin (same method, same object) confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import '../src/server/terminal-oracle-registry.ts'

const EDGE = 'https://edge.example.test'
const ROUTE = '/api/docs/:id'
const persona = (handle: string, role: string): ImpactStep['actor'] =>
  ({ handle, role, tenant: 'tenant-a', auth: 'bearer', sameSite: null }) as ImpactStep['actor']
const MEMBER = persona('member_m', 'member')
const VIEWER = persona('viewer_v', 'viewer')

function entry(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  actor: ImpactStep['actor'],
  status: number,
  json: unknown,
  requestJson?: unknown,
): ReceiptTranscriptEntry {
  const step: ImpactStep = {
    id,
    arm,
    method,
    route: ROUTE,
    pathAndQuery: path,
    status,
    actor,
    json,
    body: JSON.stringify(json),
    ...(requestJson === undefined ? {} : { requestJson, requestBody: JSON.stringify(requestJson) }),
    requestHeaders: {
      authorization: `Bearer ${actor.handle}-qa-token`,
      ...(requestJson === undefined ? {} : { 'content-type': 'application/json' }),
    },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const startedAt = 1_700_000_000_000 + seq * 100
  return { exchangeId: id, seq, op: 'http', startedAt, endedAt: startedAt + 12, origin: EDGE, step }
}

const WRITE = { visibility: 'shared' }
const DENIED = { error: 'forbidden' }

/** Member control (403) → viewer reads doc_1 → viewer PATCHes doc_1 visibility → viewer readback shows the change. */
function run(control: ReceiptTranscriptEntry) {
  const entries = [
    control,
    entry('before', 2, 'control', 'GET', '/api/docs/doc_1', VIEWER, 200, {
      id: 'doc_1',
      tenant_id: 'tenant-a',
      visibility: 'private',
    }),
    entry('prb', 3, 'probe', 'PATCH', '/api/docs/doc_1', VIEWER, 200, { ok: true }, WRITE),
    entry('after', 4, 'control', 'GET', '/api/docs/doc_1', VIEWER, 200, {
      id: 'doc_1',
      tenant_id: 'tenant-a',
      visibility: 'shared',
    }),
  ]
  const assessment = assessAuthorizationImpact({
    impactClass: 'bfla',
    steps: entries.map(e => e.step!),
  })
  const receipt = buildProofReceipt({
    vulnClass: 'bfla',
    target: { origin: EDGE, method: 'PATCH', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A viewer changed document visibility that a member peer was denied.',
  })
  const verdict = verifyReceipt(receipt, {
    runId: 'role-differential-binding',
    entries,
    oobEvents: [],
    browserTraces: [],
  })
  return { assessment, verdict }
}

test('@kernel a member DELETE denial on the template does not make a viewer PATCH a vertical differential', () => {
  const { assessment, verdict } = run(
    entry('ctl', 1, 'control', 'DELETE', '/api/docs/doc_1', MEMBER, 403, DENIED),
  )
  assert.equal(assessment.evidence.roleDifferential, false, assessment.reason)
  assert.equal(verdict.confirmed, false, verdict.reason)
})

test('@kernel a member PATCH denial on a sibling object does not make a viewer PATCH a vertical differential', () => {
  const { assessment, verdict } = run(
    entry('ctl', 1, 'control', 'PATCH', '/api/docs/doc_2', MEMBER, 403, DENIED, WRITE),
  )
  assert.equal(assessment.evidence.roleDifferential, false, assessment.reason)
  assert.equal(verdict.confirmed, false, verdict.reason)
})

test('@kernel clean twin: a member PATCH denial on the exact object binds the viewer PATCH differential', () => {
  const { assessment, verdict } = run(
    entry('ctl', 1, 'control', 'PATCH', '/api/docs/doc_1', MEMBER, 403, DENIED, WRITE),
  )
  assert.equal(assessment.evidence.roleDifferential, true, assessment.reason)
  assert.equal(verdict.confirmed, true, verdict.reason)
})
