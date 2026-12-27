/**
 * `secondary_fk_write` settlement slot binding when several exchanges share one role tag: the victim anchor
 * (`victimSetupExchange`) is the principal_b GET readback that follows principal_b's POST create (the kernel needs a
 * canonical-read anchor that the create precedes), and `beforeRead` is principal_b's 2xx GET readback rather than
 * principal_a's 404 denial-leg read. When the principal_b readback is missing, the binding stays on the first tag and
 * the kernel judges it (no cross-tenant read is promoted).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  planSecondaryFkSettlement,
  type SecondaryFkBindingRejection,
  type SecondaryFkSettlementPlan,
} from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

const B = { actorPersona: 'principal_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
const A = { actorPersona: 'principal_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }

const create = ex({
  ...B,
  exchangeId: 'create',
  seq: 1,
  method: 'POST',
  path: '/api/project/7/views',
  roleTag: 'victimSetup',
  status: 201,
  responseJson: { id: 42, title: 'v' },
})
const readback = ex({
  ...B,
  exchangeId: 'readback',
  seq: 2,
  path: '/api/project/7/views/42',
  roleTag: 'victimSetup',
  responseJson: { id: 42, title: 'v' },
})
const denial = ex({
  ...A,
  exchangeId: 'denial',
  seq: 3,
  path: '/api/project/7/views/42',
  roleTag: 'beforeRead',
  status: 404,
  responseJson: { error: 'not found' },
})
const victimBefore = ex({
  ...B,
  exchangeId: 'victimBefore',
  seq: 4,
  path: '/api/project/7/views/42',
  roleTag: 'beforeRead',
  responseJson: { id: 42, title: 'v' },
})
const probe = ex({
  ...A,
  exchangeId: 'probe',
  seq: 5,
  method: 'PUT',
  path: '/api/project/3/views/9',
  roleTag: 'probe',
  requestJson: { id: 9, title: 'x', view_id: 42 },
})

const isPlan = (
  r: SecondaryFkSettlementPlan | SecondaryFkBindingRejection,
): r is SecondaryFkSettlementPlan => 'probe' in r

function planOf(exchanges: readonly RecordedProveExchange[]): SecondaryFkSettlementPlan {
  const r = planSecondaryFkSettlement({
    exchanges,
    adopted: [{ exchangeId: 'create', value: '42', pointer: '/id' }],
    fkLeafPath: ['view_id'],
  })
  assert.ok(isPlan(r), JSON.stringify(r))
  return r
}

describe('secondary_fk_write settlement slot binding', () => {
  it('binds the principal_b POST as the create and the principal_b GET readback as the anchor', () => {
    const plan = planOf([create, readback, victimBefore, probe])
    assert.equal(plan.owner.exchangeId, 'readback')
    assert.equal(plan.probe.exchangeId, 'probe')
  })

  it('fails closed without a principal_b readback: the anchor stays the create, no cross-tenant read promoted', () => {
    const attackerRead = ex({ ...readback, ...A, exchangeId: 'attackerRead' })
    assert.equal(planOf([create, attackerRead, denial, probe]).owner.exchangeId, 'create')
  })

  it('does not promote a principal_b readback that precedes the create', () => {
    const early = ex({ ...readback, exchangeId: 'early', seq: 0 })
    assert.equal(planOf([early, create, probe]).owner.exchangeId, 'early')
  })

  it('rejects a missing victim setup', () => {
    const r = planSecondaryFkSettlement({
        exchanges: [denial, probe],
      adopted: [],
      fkLeafPath: ['view_id'],
    })
    assert.ok(!isPlan(r))
    assert.equal(r.reasonCode, 'missing_victim_setup_exchange')
  })
})
