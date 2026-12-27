/**
 * `tenancy_canary` read over a non-echoing JSON create that declares its id only under a generic root key @kernel
 * (JUDGE-C-ANCHOR-TAG-CREATED-ID).
 *
 * The owner's `POST /api/loanproducts {name: <canary>}` answers a bare `{ resourceId: 3 }` (no canary, no collection-named id
 * key). The owner then reads `/api/loanproducts/3` on the create's credential lineage, and that record owns id `3` with the
 * canary on it. A cross-tenant read of the same target binds the created object; the mint stays anchored on the create.
 * Clean twins reject: an owner readback of another id, a prober / anonymous readback, a readback without the canary, a readback
 * before the create or after the probe, a canary-carrying readback request, a broken credential lineage, the canary only in
 * an embedded sub-record, a pre-existing `<collection>/<id>`, and a client-supplied id.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4419'
const CANARY = 'kovo_tc_3c7e1a9b5d2f40e8a6c1b7d3f9e5a2c4'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
type Actor = typeof OWNER | null

interface Spec {
  readonly id: string
  readonly seq: number
  readonly actor: Actor
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: unknown
  readonly json?: unknown
  readonly fp?: string | null
  readonly auth?: false
  readonly origin?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  const fp = s.fp === undefined ? (s.actor ? `fp-${s.actor.persona}` : null) : s.fp
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: s.origin ?? ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.actor && s.auth !== false ? { authorization: `Bearer tok-${s.actor.persona}` } : {}),
      ...(s.body !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(s.body !== undefined ? { requestBody: JSON.stringify(s.body) } : {}),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: s.json === undefined ? '' : JSON.stringify(s.json),
    ...(s.json !== undefined ? { responseJson: s.json } : {}),
    actorPersona: s.actor?.persona ?? null,
    actorTenant: s.actor?.tenant ?? null,
    actorRole: s.actor?.role ?? null,
    credentialFingerprint: fp,
  }
}
const record = (id: number, name: string = CANARY) => ({ id, name, currencyCode: 'USD' })
const TARGET = '/api/loanproducts/3'

interface Round {
  readonly created?: unknown
  readonly body?: unknown
  readonly createPath?: string
  readonly readback?: Partial<Spec> | null
  readonly probe?: Partial<Spec>
  readonly earlier?: readonly Spec[]
  readonly between?: readonly Spec[]
}
function verdict(o: Round = {}): string {
  const create = ex({
    id: 'setup',
    seq: 10,
    actor: OWNER,
    method: 'POST',
    path: o.createPath ?? '/api/loanproducts',
    status: 200,
    body: o.body ?? { name: CANARY, digitsAfterDecimal: 2 },
    json: o.created ?? { resourceId: 3 },
  })
  const readback =
    o.readback === null
      ? []
      : [
          ex({
            id: 'readback',
            seq: 12,
            actor: OWNER,
            path: TARGET,
            status: 200,
            json: record(3),
            ...o.readback,
          }),
        ]
  const probe = ex({
    id: 'prb',
    seq: 20,
    actor: PROBER,
    path: TARGET,
    status: 200,
    json: record(3),
    ...o.probe,
  })
  const anon = ex({
    id: 'anon',
    seq: 21,
    actor: null,
    path: probe.path,
    status: 401,
    json: { error: 'unauthorized' },
  })
  const v = judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [
      ...(o.earlier ?? []).map(ex),
      create,
      ...(o.between ?? []).map(ex),
      ...readback,
      probe,
      anon,
    ],
  })
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}
const UNBOUND = 'victim_object_binding_missing'

describe('bare-id create bound by the owner readback: true positives', () => {
  it('fixture sanity: a collection-named created id binds without any readback (existing W10 path)', () => {
    assert.equal(verdict({ created: { loanProductId: 3 }, readback: null }), 'effect_policy_open')
  })
  it('binds { resourceId } through the owner readback of the exact created target', () => {
    assert.equal(verdict(), 'effect_policy_open')
  })
  it('binds a parent-scoped bare create ({ officeId, resourceId }) on the created collection segment', () => {
    assert.equal(verdict({ created: { officeId: 1, resourceId: 3 } }), 'effect_policy_open')
  })
  it('the owner own unrelated reads in between keep the lineage', () => {
    const list: Spec = {
      id: 'own-list',
      seq: 11,
      actor: OWNER,
      path: '/api/offices',
      status: 200,
      json: [{ id: 1 }],
    }
    assert.equal(verdict({ between: [list] }), 'effect_policy_open')
  })
})

describe('bare-id create bound by the owner readback: clean-twin rejections (0 FP)', () => {
  it('no owner readback: the bare id stays unbound', () => {
    assert.equal(verdict({ readback: null }), 'effect_policy_open')
  })
  it('readback (and probe) of a different id than the create returned', () => {
    const other = { path: '/api/loanproducts/4', json: record(4) }
    assert.equal(verdict({ readback: other, probe: other }), 'effect_policy_open')
    assert.equal(verdict({ readback: other }), 'effect_policy_open')
  })
  it('readback by the prober or by an anonymous client', () => {
    assert.equal(verdict({ readback: { actor: PROBER } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { actor: null } }), 'effect_policy_open')
  })
  it('readback omitting the canary, or holding it only in an embedded foreign record', () => {
    assert.equal(verdict({ readback: { json: record(3, 'renamed') } }), 'effect_policy_open')
    const embedded = { ...record(3, 'renamed'), related: { id: 9, name: CANARY } }
    assert.equal(verdict({ readback: { json: embedded } }), 'effect_policy_open')
  })
  it('readback recorded before the create or after the probe', () => {
    assert.equal(verdict({ readback: { seq: 5 } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { seq: 25 } }), 'effect_policy_open')
  })
  it('readback request carrying the canary (reflection), or a non-2xx readback', () => {
    assert.equal(verdict({ readback: { path: `${TARGET}?q=${CANARY}` } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { status: 404, json: record(3) } }), 'effect_policy_open')
  })
  it('readback off the create credential lineage (changed fingerprint, missing fingerprint)', () => {
    assert.equal(verdict({ readback: { fp: 'fp-other-session' } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { fp: null } }), 'effect_policy_open')
  })
  it('readback without an attested credential header, or of another query / with the canary in its request body', () => {
    assert.equal(verdict({ readback: { auth: false } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { path: `${TARGET}?fields=all` } }), 'effect_policy_open')
    assert.equal(verdict({ readback: { body: { name: CANARY } } }), 'effect_policy_open')
  })
  it('a probe on another origin than the create and its readback', () => {
    assert.equal(verdict({ probe: { origin: 'http://127.0.0.1:4420' } }), 'effect_policy_open')
  })
  it('the target was addressed before the create (pre-existing object)', () => {
    const prior: Spec = {
      id: 'prior',
      seq: 4,
      actor: OWNER,
      path: TARGET,
      status: 404,
      json: { error: 'missing' },
    }
    assert.equal(verdict({ earlier: [prior] }), 'effect_policy_open')
  })
  it('a generic id key the create request also sent is client-supplied, never server-minted', () => {
    const body = { name: CANARY, digitsAfterDecimal: 2, resourceId: 3 }
    assert.equal(verdict({ body }), 'effect_policy_open')
    assert.equal(verdict({ body: { ...body, resourceId: 4 } }), 'effect_policy_open')
    assert.equal(verdict({ body: { name: CANARY, digitsAfterDecimal: 3 } }), 'effect_policy_open')
  })
  it('R3-05 review: a generic key beside a declared collection-named id is never the created object', () => {
    assert.equal(verdict({ created: { loanProductId: 5, resourceId: 3 } }), 'effect_policy_open')
    assert.equal(verdict({ created: { id: 5, itemId: 3 } }), 'effect_policy_open')
  })
  it('R3-05 review: a declared created id of any value type or depth still disables generic keys', () => {
    for (const declared of [9007199254740993, null, 5.5, true, { value: 5 }])
      assert.equal(verdict({ created: { id: declared, resourceId: 3 } }), 'effect_policy_open')
    assert.equal(verdict({ created: { loanProduct: { id: 5 }, resourceId: 3 } }), 'effect_policy_open')
    assert.equal(verdict({ created: { data: { id: 5 }, resourceId: 3 } }), 'effect_policy_open')
  })
  it('R3-05 review: disagreeing generic ids name no single created object', () => {
    assert.equal(verdict({ created: { resourceId: 3, entityId: 5 } }), 'effect_policy_open')
    assert.equal(verdict({ created: { resourceId: 3, entityId: 3 } }), 'effect_policy_open')
  })
  it('R3-05 review: a generic key sent in another spelling or in the create query is client-supplied', () => {
    assert.equal(verdict({ body: { name: CANARY, resource_id: 3 } }), 'effect_policy_open')
    assert.equal(verdict({ createPath: '/api/loanproducts?resourceId=3' }), 'effect_policy_open')
  })
  it('the created id named twice by the probe path is ambiguous', () => {
    const twice = { path: '/api/loanproducts/3/versions/3', json: record(3) }
    assert.equal(verdict({ readback: twice, probe: twice }), 'effect_policy_open')
  })
  it('a different collection segment before the id (cross-resource collision)', () => {
    const coll = { path: '/api/charges/3', json: record(3) }
    assert.equal(verdict({ readback: coll, probe: coll }), 'effect_policy_open')
  })
})
