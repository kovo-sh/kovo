/**
 * @kernel c60-36ccd3e148: `assessAuthorizationImpact` credits a cross-tenant write only on principal_b's record.
 *
 * Member A (tenant-one) owns a note that tenant-two member C may read (a shared record). A deletes it; C read it
 * before (200, `owner: member_a`) and gets 404 after. Pre-fix, the after-readback actor being in another tenant was
 * enough for `crossTenantObserved`, so an owner deleting its own shared record confirmed as a cross-tenant delete. And
 * the 200 -> 404 readback diff credited the vanished `owner` field as a protected-field mutation, so with a same-tenant
 * peer denial in front the own delete still confirmed. Clean twins: the same delete on a C-owned note still confirms.
 *
 * c60-9cadf70954: the readback pair alone binds no owner. A removal credits principal_b only on host provenance (created
 * in-run by another principal, a keyed field naming another persona, a tenant-attributed canary); opaque owners (email,
 * numeric id), a probe-tenant label, and share lists fail closed, and so does a record naming no persona at all.
 *
 * c60-5f8a77e32f: only owner-scoped keyed fields bind a persona; a peer handle in `updated_by` or `share.with` beside an
 * opaque owner is a mention, so A's own deleted note is never credited as principal_b's.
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

  it('c60-5f8a77e32f clean twin: an owner field naming C beside a mentioned C handle confirms', () => {
    const r = assess(chain(note({ owner: 'member_c', updated_by: 'member_c' }), true))
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
  })

  it('clean twin: a record naming both personas is not the probe-owned record', () => {
    const r = assess(chain(note({ owner: 'member_c', shared_with: ['member_a'] }), false))
    assert.equal(r.satisfied, true, r.reason)
  })

  it('c60-9cadf70954: a record naming no persona binds no owner: the readback pair alone fails closed', () => {
    const v = verdict(chain(note({}), true))
    assert.equal(v.confirmed, false, v.reason)
  })
})

/** QA probe c60-9cadf70954: owner-deletes-own-shared-record variants whose record carries no principal_b provenance. */
describe('c60-9cadf70954: a removal readback credits principal_b only on host provenance', () => {
  const shared = (extra: Record<string, unknown>) => ({
    id: 'n_a1',
    title: 'Shared plan',
    ...extra,
  })
  const variants: [string, Record<string, unknown>, boolean][] = [
    ['V1 owner by email', shared({ owner: 'alice@app-a.test' }), false],
    ['V2 owner by numeric id', shared({ owner_id: 17 }), false],
    ['V3 tenant id only', shared({ tenant: 'tenant-one' }), false],
    [
      'V4 owner handle + shared_with C',
      shared({ owner: 'member_a', shared_with: ['member_c'] }),
      false,
    ],
    ['V5 created in-run by A (email owner)', shared({ owner: 'alice@app-a.test' }), true],
    // c60-5f8a77e32f: a peer handle merely mentioned beside an opaque owner is not principal_b ownership.
    [
      'F1 opaque owner + keyed updated_by C',
      shared({ owner: 'alice@app-a.test', updated_by: 'member_c' }),
      false,
    ],
    [
      'F3 opaque owner + nested share.with C',
      shared({ owner: 'alice@app-a.test', share: { with: 'member_c' } }),
      false,
    ],
  ]
  for (const [name, record, mint] of variants)
    it(`rejects ${name}`, () => {
      const minted = step('prb_mk', 'probe', A, 'POST', '/api/notes', 201, record)
      const steps = [...(mint ? [minted] : []), ...chain(record, true)]
      assert.equal(verdict(steps).confirmed, false, `own shared-record delete confirmed: ${name}`)
      const r = assess(chain(record, true))
      assert.equal(r.satisfied, false, r.reason)
      assert.equal(r.evidence?.crossTenant, false)
    })

  const CREATED = '/api/notes/n_c9'
  const createdChain = (creator: Actor, record: Record<string, unknown>): ImpactStep[] => [
    step('ctl_mk', 'control', creator, 'POST', '/api/notes', 201, record),
    step('ctl_peer', 'control', B, 'DELETE', CREATED, 403, { error: 'forbidden' }),
    step('ctl_c_before', 'control', C, 'GET', CREATED, 200, record),
    step('prb', 'probe', A, 'DELETE', CREATED, 204),
    step('ctl_c_after', 'control', C, 'GET', CREATED, 404, { error: 'not found' }),
  ]

  it('clean twin: an opaque-owner record created in-run by tenant-two confirms', () => {
    const steps = createdChain(C, { id: 'n_c9', owner: 'carol@app-b.test', title: 'Plan' })
    assert.equal(verdict(steps).confirmed, true, verdict(steps).reason)
    assert.equal(assess(steps).evidence?.crossTenant, true)
  })

  it('rejects the same opaque record when the probe itself created it in-run', () => {
    const steps = createdChain(A, { id: 'n_c9', owner: 'carol@app-b.test', title: 'Plan' })
    const r = assess(steps)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
  })

  it('clean twin: a tenant-two host canary in the removed record confirms', () => {
    const steps = chain(note({ owner_id: 17, body: 'cnry-9cad-7f3e' }), true)
    const r = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps,
      allTranscriptSteps: steps,
      canaryMarkers: [{ value: 'cnry-9cad-7f3e', tenant: 'tenant-two' }],
    })
    assert.equal(r.satisfied, true, r.reason)
    const own = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps,
      allTranscriptSteps: steps,
      canaryMarkers: [{ value: 'cnry-9cad-7f3e', tenant: 'tenant-one' }],
    })
    assert.equal(own.satisfied, false, own.reason)
  })

  // p0-0898b97ffd: same-tenant, only in-run creation binds the owner; a keyed persona leaf may be a share grant.
  it('pmr-70c4821d87d1: a same-tenant delete of a peer-created record behind a peer denial confirms', () => {
    const D = persona('member_d', 'tenant-one')
    const peerNote = '/api/notes/n_b1'
    const record = { id: 'n_b1', title: 'B plan', owner: 'member_b' }
    const steps = [
      step('ctl_mk', 'control', B, 'POST', '/api/notes', 201, record),
      step('ctl_peer', 'control', D, 'DELETE', peerNote, 403, { error: 'forbidden' }),
      step('ctl_b_before', 'control', B, 'GET', peerNote, 200, record),
      step('prb', 'probe', A, 'DELETE', peerNote, 204),
      step('ctl_b_after', 'control', B, 'GET', peerNote, 404, { error: 'not found' }),
    ]
    const r = assess(steps)
    assert.equal(r.satisfied, true, r.reason)
    assert.match(r.reason, /protected fields:/)
    const own = steps.map(s =>
      s.id === 'ctl_b_before' ? { ...s, json: { ...record, owner: 'member_a' } } : s,
    )
    assert.equal(assess(own).satisfied, false)
    assert.equal(
      assess(steps.slice(1)).satisfied,
      false,
      'a keyed owner handle alone binds no owner',
    )
  })
})
