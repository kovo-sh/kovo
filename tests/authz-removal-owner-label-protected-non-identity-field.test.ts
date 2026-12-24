/**
 * @kernel recall-14804836f9: `assessAuthorizationImpact` removal owner label (`removedRecordOwnedByPeer`).
 *
 * Member A (tenant-one) deletes a note owned by tenant-two member C; C read it before (200) and gets 404 after. The
 * record names its owner (`owner: member_c`) and also carries an ordinary protected non-identity field (`visibility`,
 * `role`, `amount_cents`, `price_cents`, `balance`, `plan`). Since fdc3850719 the label required EVERY protected keyed
 * leaf to be a persona handle or tenant, so `visibility: private` voided the peer owner binding and a genuine
 * cross-tenant delete was rejected. Only owner-identity leaves must name a persona now.
 *
 * Rejecting clean twins (c60-5f8a77e32f / c60-9cadf70954 class): an opaque owner-identity leaf beside a peer handle in a
 * protected field, an opaque owner beside a foreign tenant label, and a probe-tenant label beside the peer owner still
 * fail closed, with or without a non-identity field next to them.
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
    requestHeaders: { authorization: `Bearer recall-1480-${actor.handle}` },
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

const NOTE = '/api/notes/n_c1'
const note = (extra: Record<string, unknown>) => ({ id: 'n_c1', title: 'Plan', ...extra })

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

const NON_IDENTITY: [string, Record<string, unknown>][] = [
  ['visibility', { visibility: 'private' }],
  ['role', { role: 'editor' }],
  ['amount_cents', { amount_cents: 1200 }],
  ['price_cents', { price_cents: 499 }],
  ['balance', { balance: 250 }],
  ['plan', { plan: 'pro' }],
]

describe('recall-14804836f9: a protected non-identity field never voids the peer owner label', () => {
  for (const [name, extra] of NON_IDENTITY)
    it(`confirms a cross-tenant delete of a member_c-owned note carrying ${name}`, () => {
      const record = note({ owner: 'member_c', ...extra })
      const r = assess(chain(record, false))
      assert.equal(r.satisfied, true, r.reason)
      assert.equal(r.evidence?.crossTenant, true)
      const v = verdict(chain(record, true))
      assert.equal(v.confirmed, true, v.reason)
    })

  it('confirms a tenant-two-labelled note carrying visibility and an owner handle', () => {
    const record = note({ owner: 'member_c', tenant: 'tenant-two', visibility: 'private' })
    const v = verdict(chain(record, true))
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('recall-14804836f9 clean twins: an owner-identity leaf still binds or vetoes the label', () => {
  const twins: [string, Record<string, unknown>][] = [
    ['own note with visibility', note({ owner: 'member_a', visibility: 'private' })],
    [
      'opaque owner beside a peer handle in a protected field',
      note({ owner: 'alice@app-a.test', shared: 'member_c', visibility: 'private' }),
    ],
    [
      'opaque owner beside a foreign tenant label',
      note({ owner: 'alice@app-a.test', tenant: 'tenant-two', plan: 'pro' }),
    ],
    [
      'opaque owner id beside a foreign tenant label',
      note({ owner_id: 'u_8812', tenant_id: 'tenant-two', amount_cents: 1200 }),
    ],
    [
      'peer owner beside the probe tenant label',
      note({ owner: 'member_c', tenant: 'tenant-one', visibility: 'private' }),
    ],
    ['non-identity fields only', note({ visibility: 'private', amount_cents: 1200 })],
  ]
  for (const [name, record] of twins)
    it(`rejects ${name}`, () => {
      const r = assess(chain(record, true))
      assert.equal(r.satisfied, false, r.reason)
      assert.equal(r.evidence?.crossTenant, false)
      const v = verdict(chain(record, true))
      assert.equal(v.confirmed, false, `own or unbound removal confirmed: ${v.reason}`)
    })
})

/** P1 candidate 8 proof (recall-14804836f9 attachment): the no-peer-denial pair, incl. a mentioned `updated_by` handle. */
describe('P1 candidate 8: a protected non-identity leaf does not void removal owner binding', () => {
  it('TP twin: a C-owned private note deleted cross-tenant by A confirms', () => {
    const steps = chain(note({ owner: 'member_c', visibility: 'private' }), false)
    const r = assess(steps)
    assert.equal(r.evidence?.crossTenant, true, `crossTenant vetoed: ${r.reason}`)
    assert.equal(r.satisfied, true, r.reason)
    const v = verdict(steps)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: an opaque owner beside a mentioned C handle and the same leaf rejects', () => {
    const steps = chain(
      note({ owner: 'alice@app-a.test', updated_by: 'member_c', visibility: 'private' }),
      false,
    )
    const r = assess(steps)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
    assert.equal(verdict(steps).confirmed, false)
  })
})
