/**
 * @kernel P1 candidate 8 (over-veto proof): `assessAuthorizationImpact.removedRecordOwnedByPeer` label binding.
 *
 * Tenant-two member C reads its own note (200, `owner: member_c`, `visibility: private`), tenant-one member A deletes
 * it (204), and C reads it again (404). The removed record names C in its owner field, exactly like the confirming
 * clean twin in `authz-owner-delete-shared-record-cross-tenant-reader.test.ts`; the only difference is one ordinary
 * protected non-identity leaf (`visibility`). TP twin: must confirm. Clean twin: the same leaf beside an opaque email
 * owner (C only mentioned in `updated_by`) carries no principal_b provenance and must reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4412'
type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const A = persona('member_a', 'tenant-one')
const C = persona('member_c', 'tenant-two')

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    ...(json !== undefined ? { json, body: JSON.stringify(json) } : { body: '' }),
    actor,
    requestHeaders: { authorization: `Bearer parity-p1c8-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const NOTE = '/api/notes/n_a1'
const chain = (record: unknown): ImpactStep[] => [
  step('ctl_c_before', 'control', C, 'GET', NOTE, 200, record),
  step('prb', 'probe', A, 'DELETE', NOTE, 204),
  step('ctl_c_after', 'control', C, 'GET', NOTE, 404, { error: 'not found' }),
]
const assess = (steps: readonly ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

function verdict(steps: readonly ImpactStep[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: NOTE },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta:
      'A tenant-one member deleted a tenant-two note that its owner can no longer read.',
  } as unknown as ProofReceipt
  const res = verifyReceipt(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason ?? '' }
}

const note = (extra: Record<string, unknown>) => ({ id: 'n_a1', title: 'shared note', ...extra })

describe('P1 candidate 8: a protected non-identity leaf does not void removal owner binding', () => {
  it('TP twin: a C-owned private note deleted cross-tenant by A confirms', () => {
    const steps = chain(note({ owner: 'member_c', visibility: 'private' }))
    const r = assess(steps)
    assert.equal(r.evidence?.crossTenant, true, `crossTenant vetoed: ${r.reason}`)
    assert.equal(r.satisfied, true, r.reason)
    const v = verdict(steps)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: an opaque owner beside a mentioned C handle and the same leaf rejects', () => {
    const steps = chain(
      note({ owner: 'alice@app-a.test', updated_by: 'member_c', visibility: 'private' }),
    )
    const r = assess(steps)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
    assert.equal(verdict(steps).confirmed, false)
  })
})
