// @kernel @fixes c60-08da60764a
/**
 * c60-08da60764a (QA 799f24772 n7): `webhookReadbackBound` binds a processed delivery only on an identifier that was
 * ABSENT before the delivery. A pre-existing id (a foreign key the server already served), a missing / later /
 * cross-actor / unreadable baseline, an escaped spelling of a pre-existing id, or a 1-char / substring-only hit never
 * binds; a freshly minted delivery id absent from the identical pre-delivery readback and served as an exact id field
 * afterwards still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { webhookReadbackBound } from '../src/server/kernel/receipts/proof-receipt-2.ts'

const ORIGIN = 'https://hooks.acme.test'
const EVT = 'evt_7Qm2xK9p'
const CUSTOMER = 'cus_Lr4w8ZtN'
const LIST = '/api/deliveries'

const step = (overrides: Partial<ImpactStep>): ImpactStep => ({
  id: 's',
  arm: 'control',
  method: 'GET',
  pathAndQuery: LIST,
  status: 200,
  actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer', sameSite: null },
  origin: ORIGIN,
  ...overrides,
})

const probe = step({
  id: 'prb',
  arm: 'probe',
  method: 'POST',
  pathAndQuery: '/webhooks/settlement',
  startedAt: 100,
  endedAt: 110,
})
const request = { event_id: EVT, customer_id: CUSTOMER, reference: 'invoice-77-settled' }
const baseline = (o: Partial<ImpactStep> = {}): ImpactStep =>
  step({ id: 'base', startedAt: 50, endedAt: 60, json: { data: [] }, ...o })
const readback = (o: Partial<ImpactStep> = {}): ImpactStep =>
  step({
    id: 'rb',
    startedAt: 200,
    endedAt: 210,
    json: { data: [{ id: EVT, reference: 'invoice-77-settled' }] },
    ...o,
  })
const bound = (base: ImpactStep | null, rb: ImpactStep, req: unknown = request): boolean =>
  base === null
    ? webhookReadbackBound([probe, rb], 0, req)
    : webhookReadbackBound([base, probe, rb], 1, req)

describe('c60-08da60764a webhookReadbackBound requires pre-delivery absence of the bound id', () => {
  it('positive control: a fresh delivery id absent before and served as an exact id field after binds', () => {
    assert.equal(bound(baseline(), readback()), true)
  })

  it('a pre-existing foreign key already served before the delivery never binds', () => {
    const fk = { data: [{ id: CUSTOMER, reference: 'invoice-77-settled' }] }
    assert.equal(bound(baseline({ json: fk }), readback({ json: fk })), false)
  })

  it('an escaped spelling of a pre-existing id in the baseline body still counts as present', () => {
    const escaped = `{"data":[{"id":"${CUSTOMER.replace('_', '\\u005f')}"}]}`
    const fk = { data: [{ id: CUSTOMER, reference: 'invoice-77-settled' }] }
    assert.equal(bound(baseline({ json: undefined, body: escaped }), readback({ json: fk })), false)
  })

  it('no baseline, a post-probe, cross-actor, different-request or unreadable baseline never binds', () => {
    assert.equal(bound(null, readback()), false)
    assert.equal(bound(baseline({ startedAt: 105, endedAt: 120 }), readback()), false)
    const other = {
      handle: 'member_b',
      role: 'member',
      tenant: 'org_a',
      auth: 'bearer',
      sameSite: null,
    } as const
    assert.equal(bound(baseline({ actor: other }), readback()), false)
    assert.equal(bound(baseline({ pathAndQuery: `${LIST}?status=failed` }), readback()), false)
    assert.equal(bound(baseline({ status: 500 }), readback()), false)
    assert.equal(bound(baseline({ json: undefined, body: undefined }), readback()), false)
  })

  it('a 1-char id or a substring-only hit inside an unrelated token never binds', () => {
    const shortReq = { event_id: 'e', reference: 'invoice-77-settled' }
    const shortRb = readback({ json: { data: [{ id: 'e', reference: 'invoice-77-settled' }] } })
    assert.equal(bound(baseline(), shortRb, shortReq), false)
    const embedded = { data: [{ id: `${EVT}-archived`, reference: 'invoice-77-settled' }] }
    assert.equal(bound(baseline(), readback({ json: embedded })), false)
    const prose = { data: [{ note: `replayed ${EVT}`, reference: 'invoice-77-settled' }] }
    assert.equal(bound(baseline(), readback({ json: prose })), false)
  })
})
