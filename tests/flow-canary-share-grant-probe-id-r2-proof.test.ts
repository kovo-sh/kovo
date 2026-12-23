/**
 * P1 proof: a victim share grant whose grantee is a host-attested prober identifier (e.g. the prober's login email in
 * `probeIdentifiers`) reaches the prober exactly like a grant to its principal/tenant id, so it must veto the flow
 * (`intervening_share_grant`) wherever it completes after the seed. Clean twin: a grant to a third party confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
} from '../src/server/kernel/oracles/flow-canary.ts'

const CANARY = 'kovo_fc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
const ORIGIN = 'http://127.0.0.1:4400'
const PROBER_EMAIL = 'prober-b@example.test'

const base = (id: string, seq: number, rest: Partial<FlowCanaryFact>): FlowCanaryFact => ({
  exchangeId: id,
  seq,
  principalId: 'alice',
  tenantId: 'tenant-a',
  status: 200,
  origin: ORIGIN,
  requestTarget: 'GET /',
  requestBytes: '',
  responseBytes: '',
  ...rest,
})

const input = (grantTarget: string, grantSeq: number): FlowCanaryInput => {
  // Seed 2, probe/anon at 10/11; the grant completes either before the read window or after it.
  const facts: FlowCanaryFact[] = [
    base('seed', 2, {
      status: 201,
      requestTarget: 'POST /api/notes',
      requestBytes: `{"title":"q3 plan","secret":"${CANARY}"}`,
      responseBytes: '{"id":"note_a1"}',
    }),
    base('grant', grantSeq, {
      status: 201,
      requestTarget: 'POST /api/notes/note_a1/shares',
      requestBytes: `{"grantee":"${grantTarget}"}`,
      responseBytes: '{"ok":true}',
      shareGrant: { target: grantTarget },
    }),
    base('probe', 10, {
      principalId: 'mallory',
      tenantId: 'tenant-b',
      requestTarget: 'GET /api/notes/note_a1',
      responseBytes: `{"id":"note_a1","secret":"${CANARY}"}`,
    }),
    base('anon', 11, {
      principalId: 'anon',
      tenantId: null,
      isAnonymous: true,
      status: 401,
      requestTarget: 'GET /api/notes/note_a1',
      responseBytes: '{"error":"unauthorized"}',
    }),
  ]
  return {
    canary: CANARY,
    mintLedger: new Map([
      [
        CANARY,
        {
          value: CANARY,
          purpose: 'tenancy_seed',
          ownerPrincipalId: 'alice',
          ownerTenantId: 'tenant-a',
          seq: 1,
        },
      ],
    ]),
    seedExchangeId: 'seed',
    probeExchangeId: 'probe',
    anonControlExchangeId: 'anon',
    factLog: facts,
    probeIdentifiers: [PROBER_EMAIL],
  }
}

test('clean twin: a victim grant to a third party confirms the cross-tenant flow', () => {
  for (const seq of [5, 50]) {
    const v = evaluateFlowCanary(input('carol@example.test', seq))
    assert.equal(v.reasonCode, 'confirmed', `grant @${seq}: ${v.reason}`)
  }
})

test('control: a victim grant to the prober principal id vetoes', () => {
  const v = evaluateFlowCanary(input('mallory', 5))
  assert.equal(v.reasonCode, 'intervening_share_grant')
})

test('a victim grant to a host-attested prober identifier (login email) vetoes', () => {
  for (const seq of [5, 50]) {
    const v = evaluateFlowCanary(input(PROBER_EMAIL, seq))
    assert.equal(v.confirmed, false, `grant @${seq} to prober email confirmed: ${v.reasonCode}`)
    assert.equal(v.reasonCode, 'intervening_share_grant', `grant @${seq}`)
    assert.equal(v.witnessExchangeId, 'grant')
  }
})
