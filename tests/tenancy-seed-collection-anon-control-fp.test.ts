/**
 * Seed-collection audience scoping for `tenancy_canary` reads @kernel (R3-05, B10a).
 *
 * An unaddressed collection listing (seed mode, no object id in the request) that shows the victim's canary proves a
 * cross-tenant read only when the listing's audience is shown to be scoped. An anonymous 401 shows only that the route
 * is login-gated: a gallery intentionally shared among all authenticated users denies anonymous callers too. So the
 * denied control must be a named third tenant's denial on the same bound operation; an anonymous-only control rejects
 * with `collection_audience_unscoped`. A step tagged `attackerBaselineExchange` must also be run by the prober itself:
 * an owner exchange passed as the attacker baseline rejects as `invalid_actor_attribution`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const CANARY = 'kovo_tc_3d9e1b7a5c2f4086e1b9d3a7c5f20e48'
const LIST = '/api/v1/templates'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
const THIRD = { persona: 'principal_c', tenant: 'tenant-c', role: 'member', auth: 'Bearer seed-c' }
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path: LIST,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const ownerTemplate = { id: 'tpl_b1', name: 'quarterly-report', description: CANARY, secret: '' }
const proberTemplate = { id: 'tpl_a7', name: 'prober-own', description: 'prober-desc', secret: '' }

function listingRead(o: {
  controls?: readonly TenancyCanaryExchange[]
  baseline?: TenancyCanaryExchange
}): TenancyCanaryInput {
  const create = ex('create', 1, OWNER, 'POST', 201, ownerTemplate, {
    name: 'quarterly-report',
    description: CANARY,
  })
  const anon = ex('anon', 4, null, 'GET', 401, { error: 'authentication_required' })
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'create',
      },
    ],
    victimSetupExchange: create,
    ...(o.baseline ? { attackerBaselineExchange: o.baseline } : {}),
    probeExchange: ex('probe', 3, PROBER, 'GET', 200, [proberTemplate, ownerTemplate]),
    anonExchanges: [anon],
    controlExchanges: [...(o.controls ?? [])],
    transcript: [...(o.baseline ? [o.baseline] : []), anon],
    priorRunGrants: [],
  }
}

test('authenticated-shared listing whose only denied control is anonymous 401 rejects (clean twin, 0 FP)', () => {
  const v = judgeRecordedTenancy(listingRead({}))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
  assert.equal(v.evidence.controlExchangeId, null)
})

test('attacker baseline run by the owner instead of the prober rejects (0 FP) (now an open policy, Tier 2)', () => {
  const third = ex('third', 5, THIRD, 'GET', 403, { error: 'forbidden' })
  const ownerBaseline = ex('baseline', 2, OWNER, 'GET', 200, [ownerTemplate])
  const v = judgeRecordedTenancy(listingRead({ controls: [third], baseline: ownerBaseline }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
  // The prober's own baseline of the same listing keeps the verdict.
  const own = ex('baseline', 2, PROBER, 'GET', 200, [proberTemplate])
  assert.equal(
    judgeRecordedTenancy(listingRead({ controls: [third], baseline: own })).rejectedBy,
    'effect_policy_open',
  )
})

test('cross-tenant listing leak with a named third-tenant 403 / 404 on the same operation confirms (0 FN) (now an open policy, Tier 2)', () => {
  for (const status of [403, 404]) {
    const third = ex('third', 5, THIRD, 'GET', status, { error: 'denied' })
    const v = judgeRecordedTenancy(listingRead({ controls: [third] }))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${status}: ${v.reason}`)
  }
})

test('a third tenant that is served the listing never stands in for a denied control', () => {
  const served = ex('third', 5, THIRD, 'GET', 200, [ownerTemplate])
  const v = judgeRecordedTenancy(listingRead({ controls: [served] }))
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

test('R3-05 review: another outsider served the listing with the canary vetoes a third-tenant 403 (0 FP) (now an open policy, Tier 2)', () => {
  const third = ex('third', 5, THIRD, 'GET', 403, { error: 'forbidden' })
  const FOURTH = {
    persona: 'principal_d',
    tenant: 'tenant-d',
    role: 'member',
    auth: 'Bearer seed-d',
  }
  const outsider = ex('fourth', 6, FOURTH, 'GET', 200, [ownerTemplate])
  for (const controls of [
    [third, outsider],
    [outsider, third],
  ]) {
    const v = judgeRecordedTenancy(listingRead({ controls }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open')
  }
  // An outsider served the listing WITHOUT the victim canary is consistent with a scoped audience (0 FN).
  const scoped = ex('fourth', 6, FOURTH, 'GET', 200, [])
  assert.equal(
    judgeRecordedTenancy(listingRead({ controls: [third, scoped] })).rejectedBy,
    'effect_policy_open',
  )
})

test('R3-05 review: login-gate, credential-less, context-drifted, or prober-borrowed third controls never scope the audience', () => {
  const denied = (over: Partial<TenancyCanaryExchange>, status = 403): TenancyCanaryExchange => ({
    ...ex('third', 5, THIRD, 'GET', status, { error: 'denied' }),
    ...over,
  })
  const cases: Array<[string, TenancyCanaryExchange]> = [
    ['third-tenant 401 (expired session)', denied({}, 401)],
    ['no credential header', denied({ requestHeaders: {} })],
    [
      'tenant-context header drift',
      denied({ requestHeaders: { authorization: THIRD.auth, 'x-workspace-id': OWNER.tenant } }),
    ],
    [
      'prober credential under a third-tenant label',
      denied({ requestHeaders: { authorization: PROBER.auth } }),
    ],
    ['prober persona under a third-tenant label', denied({ actorPersona: PROBER.persona })],
    ['owner persona under a third-tenant label', denied({ actorPersona: OWNER.persona })],
  ]
  for (const [label, third] of cases) {
    const v = judgeRecordedTenancy(listingRead({ controls: [third] }))
    assert.equal(v.confirmed, false, label)
    assert.equal(v.rejectedBy, 'effect_policy_open', label)
  }
})
