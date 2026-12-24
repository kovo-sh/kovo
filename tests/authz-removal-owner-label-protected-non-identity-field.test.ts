/**
 * @kernel recall-14804836f9: `assessAuthorizationImpact` removal owner label (`removedRecordOwnedByPeer`).
 *
 * Member A (tenant-one) deletes a note owned by tenant-two member C; C read it before (200) and gets 404 after. The
 * record names its owner (`owner: member_c`) and also carries an ordinary protected non-identity field (`visibility`,
 * `role`, `amount_cents`, `price_cents`, `balance`, `plan`). Since fdc3850719 the label required EVERY protected keyed
 * leaf to be a persona handle or tenant. A typed price leaf (`isPriceField`: `amount_cents`, `price_cents`) is never an
 * owner, so it no longer voids the peer owner binding.
 *
 * pmr-e8058747abff: every other protected keyed leaf still must name a persona. Narrowing the veto to name-matched
 * owner-identity leaves let an opaque `account_id` / `org_id` / `organization_id` / `identity` / `acting_as` (ownership
 * columns that may hold the probe's own account) pass beside a peer handle in a protected field, crediting an owner
 * deleting its own shared record as a cross-tenant delete. With no typed non-owner class for them, `visibility`, `role`,
 * `balance` and `plan` fail closed too.
 *
 * Rejecting clean twins (c60-5f8a77e32f / c60-9cadf70954 class): an opaque owner-identity leaf beside a peer handle in a
 * protected field, an opaque owner beside a foreign tenant label, and a probe-tenant label beside the peer owner still
 * fail closed, with or without a price field next to them.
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

const PRICE: [string, Record<string, unknown>][] = [
  ['amount_cents', { amount_cents: 1200 }],
  ['price_cents', { price_cents: 499 }],
]

describe('recall-14804836f9: a protected price field never voids the peer owner label', () => {
  for (const [name, extra] of PRICE)
    it(`confirms a cross-tenant delete of a member_c-owned note carrying ${name}`, () => {
      const record = note({ owner: 'member_c', ...extra })
      const r = assess(chain(record, false))
      assert.equal(r.satisfied, true, r.reason)
      assert.equal(r.evidence?.crossTenant, true)
      const v = verdict(chain(record, true))
      assert.equal(v.confirmed, true, v.reason)
    })

  it('confirms a tenant-two-labelled note carrying a price and an owner handle', () => {
    const record = note({ owner: 'member_c', tenant: 'tenant-two', amount_cents: 1200 })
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
    // pmr-e8058747abff: an opaque ownership column (not a name-matched owner-identity leaf) beside a peer handle.
    [
      'opaque account_id beside a peer handle',
      note({ account_id: 'acct_9f31', shared: 'member_c' }),
    ],
    [
      'opaque account_id beside a peer handle and a price',
      note({ account_id: 'acct_9f31', shared: 'member_c', amount_cents: 1200 }),
    ],
    ['opaque org_id beside a peer handle', note({ org_id: 'org_77', shared: 'member_c' })],
    [
      'opaque organization_id beside a peer owner',
      note({ owner: 'member_c', organization_id: '4411' }),
    ],
    ['opaque identity beside a peer handle', note({ identity: 'id_5c2e', shared: 'member_c' })],
    ['opaque acting_as beside a peer owner', note({ owner: 'member_c', acting_as: 'svc_12' })],
    // No typed non-owner class: an opaque protected leaf other than a price fails closed.
    ...[{ visibility: 'private' }, { role: 'editor' }, { balance: 250 }, { plan: 'pro' }].map(
      (extra): [string, Record<string, unknown>] => [
        `peer owner beside an opaque ${Object.keys(extra)[0]}`,
        note({ owner: 'member_c', ...extra }),
      ],
    ),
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

/**
 * P1 candidate 8 proof (recall-14804836f9 attachment): the no-peer-denial pair, incl. a mentioned `updated_by` handle.
 * pmr-e8058747abff: only a typed price leaf is a non-owner protected leaf; an opaque `visibility` fails closed (above).
 */
describe('P1 candidate 8: a protected non-identity leaf does not void removal owner binding', () => {
  it('TP twin: a C-owned priced note deleted cross-tenant by A confirms', () => {
    const steps = chain(note({ owner: 'member_c', amount_cents: 1200 }), false)
    const r = assess(steps)
    assert.equal(r.evidence?.crossTenant, true, `crossTenant vetoed: ${r.reason}`)
    assert.equal(r.satisfied, true, r.reason)
    const v = verdict(steps)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('clean twin: an opaque owner beside a mentioned C handle and the same leaf rejects', () => {
    const steps = chain(
      note({ owner: 'alice@app-a.test', updated_by: 'member_c', amount_cents: 1200 }),
      false,
    )
    const r = assess(steps)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
    assert.equal(verdict(steps).confirmed, false)
  })
})
