/**
 * Proof (QA bug-hunt e2f2c92a1, recall-2c6a75430c): the Tier 2 selector pools anonymous serves across capsules, but the
 * JSON-RPC batch scope-out (`servesProbeAnonymously`) only covered the row's own capsule. Two attempts on the same batch
 * operation, each with an anonymous control that typed-refused the probed call, vetoed each other as
 * `operation_anon_2xx`. A pooled serve now carries the RPC object it provably withheld, so it no longer vetoes a probe
 * naming that object. Clean twins keep the veto: a sibling anonymous batch served the target, or withheld another object.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4411/'
const PATH = '/rpc'
const JSON_CT = { 'content-type': 'application/json' }
const reqFor = (recordId: string): string =>
  JSON.stringify([
    { jsonrpc: '2.0', id: 1, method: 'record.get', params: { id: recordId } },
    { jsonrpc: '2.0', id: 2, method: 'notice.list', params: {} },
  ])
const NOTICES = [{ id: 'n-1', text: 'maintenance window' }]
const served = (id: number, result: unknown) => ({ jsonrpc: '2.0', id, result })
const refused = (id: number) => ({
  jsonrpc: '2.0',
  id,
  error: { code: -32001, message: 'Forbidden' },
})
const probeReply = (recordId: string): string =>
  JSON.stringify([served(1, { id: recordId, title: 'tenant-a settings' }), served(2, NOTICES)])
const ANON_REFUSED = JSON.stringify([refused(1), served(2, NOTICES)])

const fact = (
  id: string,
  persona: string | null,
  req: string,
  body: string,
  seq: number,
): KisFact => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  path: PATH,
  status: 200,
  actorPersona: persona,
  actorTenant: persona ? 'tenant-a' : null,
  actorRole: persona ? 'member' : null,
  isAnonymous: persona === null,
  requestHeaders: JSON_CT,
  requestBody: req,
  responseHeaders: JSON_CT,
  responseBody: body,
})

function capsule(
  id: string,
  anonReply: string,
  opts: { probeRecord?: string; anonRecord?: string } = {},
): SealedKisRow {
  const probeRecord = opts.probeRecord ?? 'rec-7f3a'
  const anonRecord = opts.anonRecord ?? probeRecord
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [
      fact(`${id}-prb`, 'member_a', reqFor(probeRecord), probeReply(probeRecord), 0),
      fact(`${id}-anon`, null, reqFor(anonRecord), anonReply, 1),
    ],
    personas: [],
    claims: { probe: `${id}-prb`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode: 'missing_role_restriction_premise',
      rejectedBy: 'missing_role_restriction_premise',
      reason: 'missing_role_restriction_premise',
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  return { id, snapshot }
}

const select = (rows: readonly SealedKisRow[]) => {
  const s = selectWireLeads({ rows, confirmed: [] })
  return { anon: s.drops.get('operation_anon_2xx') ?? 0, leads: s.leads.length }
}

describe('JSON-RPC batch: sibling attempts with equally refused anonymous controls never veto each other', () => {
  test('two attempts on one batch operation, both anon-refused: one lead, no anon veto', () => {
    assert.deepEqual(select([capsule('a', ANON_REFUSED), capsule('b', ANON_REFUSED)]), {
      anon: 0,
      leads: 1,
    })
  })

  test('clean twin: a sibling anonymous batch served the target record keeps the veto on both', () => {
    assert.deepEqual(select([capsule('a', ANON_REFUSED), capsule('b', probeReply('rec-7f3a'))]), {
      anon: 2,
      leads: 0,
    })
  })

  test('clean twin: a sibling anonymous serve that withheld another object still vetoes', () => {
    const other = capsule('b', ANON_REFUSED, { probeRecord: 'rec-9c1d' })
    assert.equal(select([capsule('a', ANON_REFUSED), other]).anon, 2)
  })
})
