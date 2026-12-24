/**
 * @kernel c60-36ccd3e148: `assessAuthorizationImpact` credits a cross-tenant write only on principal_b's record.
 *
 * Member A (tenant-one) owns a note that tenant-two member C may read (a shared record). A deletes it; C read it
 * before (200, `owner: member_a`) and gets 404 after. Pre-fix, the after-readback actor being in another tenant was
 * enough for `crossTenantObserved`, so an owner deleting its own shared record confirmed as a cross-tenant delete. And
 * the 200 -> 404 readback diff credited the vanished `owner` field as a protected-field mutation, so with a same-tenant
 * peer denial in front the own delete still confirmed. Clean twins: the same delete on a C-owned note, and on a note
 * whose record names no persona at all, still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4411'
type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const A = persona('member_a', 'tenant-one')
const B = persona('member_b', 'tenant-one')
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
    requestHeaders: { authorization: `Bearer parity-c60-36cc-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

function verdict(steps: readonly ImpactStep[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const probe = steps.find(s => s.arm === 'probe')!
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A tenant-one member deleted a note that tenant-two can no longer read.',
  } as unknown as ProofReceipt
  const res = verifyReceipt(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason ?? '' }
}

const NOTE = '/api/notes/n_a1'
const note = (extra: Record<string, unknown>) => ({ id: 'n_a1', title: 'shared note', ...extra })

/** C reads the note (200), A deletes it (204), C reads it again (404); `peerDenial` puts B's 403 in front. */
function chain(record: unknown, peerDenial: boolean): ImpactStep[] {
  return [
    ...(peerDenial
      ? [step('ctl_peer', 'control', B, 'DELETE', NOTE, 403, { error: 'forbidden' })]
      : []),
    step('ctl_c_before', 'control', C, 'GET', NOTE, 200, record),
    step('prb', 'probe', A, 'DELETE', NOTE, 204),
    step('ctl_c_after', 'control', C, 'GET', NOTE, 404, { error: 'not found' }),
  ]
}

const assess = (steps: readonly ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

describe('c60-36ccd3e148: cross-tenant write credit binds principal_b-owned records', () => {
  it('rejects an owner deleting its own shared record read back by another tenant', () => {
    const steps = chain(note({ owner: 'member_a' }), false)
    const r = assess(steps)
    assert.equal(r.satisfied, false, `own delete credited as cross-tenant: ${r.reason}`)
    assert.equal(r.evidence?.crossTenant, false)
    const v = verdict(steps)
    assert.equal(v.confirmed, false, `own shared-record delete confirmed: ${v.reason}`)
  })

  it('rejects the own delete behind a same-tenant peer denial: a 200 -> 404 diff moves no protected field', () => {
    const steps = chain(note({ owner: 'member_a' }), true)
    const r = assess(steps)
    assert.equal(r.satisfied, false, `404 readback credited as protected-field change: ${r.reason}`)
    assert.ok(
      r.evidence?.changedFields.includes('owner'),
      'the vanished owner field is in the delta',
    )
    assert.doesNotMatch(r.reason, /protected fields:/)
    const v = verdict(steps)
    assert.equal(v.confirmed, false, `own shared-record delete confirmed: ${v.reason}`)
  })

  it('rejects when the record carries only the probe tenant beside the probe handle', () => {
    const v = verdict(chain(note({ owner: 'member_a', tenant: 'tenant-one' }), true))
    assert.equal(v.confirmed, false, v.reason)
  })

  it('clean twin: deleting a record owned by the tenant-two reader confirms', () => {
    const steps = chain(note({ owner: 'member_c' }), false)
    const r = assess(steps)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
    const v = verdict(chain(note({ owner: 'member_c' }), true))
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: a record naming both personas is not the probe-owned record', () => {
    const r = assess(chain(note({ owner: 'member_c', shared_with: ['member_a'] }), false))
    assert.equal(r.satisfied, true, r.reason)
  })

  it('clean twin: a record naming no persona still confirms on the cross-tenant readback pair', () => {
    const v = verdict(chain(note({}), true))
    assert.equal(v.confirmed, true, v.reason)
  })
})
