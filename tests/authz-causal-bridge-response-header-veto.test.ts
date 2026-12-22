/**
 * QA-CAAB-B @kernel: the C95-S4 entity-tenancy veto (`entityTenantMiss`, `authz-causal-bridge-cross-tenant.ts`) read the
 * target, request header values and request / response bodies of the create and every owner read, but never a response
 * header, while its sibling `carries` reads them. A create answered `201 Location: /api/inboxes/<actor tenant>/notes/n-1`
 * (a cross-tenant submitter filing INTO the actor's inbox) whose body names only the victim tenant confirmed. Every plane
 * is now read through `principalPlanesOf` plus every response header name and value, so the bridge rejects
 * `entity_in_actor_tenant`; a header naming no actor tenant keeps the round confirming. Harness: the C95-S4 round of
 * `tests/kernel-c95-w3-authz-causal-bridge.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  CrossTenantDeltaRequest,
  EntityTenantBinding,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { createKernel, type CausalProofFacadeResult } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const VICTIM = 'tn_victim_b'
const ACTOR = 'tn_actor_a'
const BINDING: EntityTenantBinding = {
  tenantPath: [{ kind: 'key', key: 'tenant' }],
  victimTenant: { kind: 'string', value: VICTIM },
  actorTenant: { kind: 'string', value: ACTOR },
}
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const jsonRes = (status: number, body: unknown, extra: Record<string, string> = {}) => ({
  status,
  responseHeaders: { ...JSON_HDR, ...extra },
  responseBody: JSON.stringify(body),
})
const create = (extra: Record<string, string> = {}): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code: '0' }),
  ...jsonRes(201, { id: 'n-1', code: '0', tenant: VICTIM }, extra),
})
const getNote = (code: string, extra: Record<string, string> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'n-1', code }, extra),
})
const patchNote = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code: MINT }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
})
/** Owner create (in the victim tenant), owner baseline, a foreign peer and anon denied, the attacker write, readback. */
function round(o: { create?: Raw; baseline?: Raw; readback?: Raw } = {}): readonly Step[] {
  return [
    ['create', o.create ?? create()],
    ['baseline', o.baseline ?? getNote('0')],
    ['outsider', patchNote('peer', 403)],
    ['anon', patchNote(null, 401)],
    ['probe', patchNote('attacker', 200)],
    ['readback', o.readback ?? getNote(MINT)],
  ]
}
function request(steps: readonly Step[]): CrossTenantDeltaRequest {
  const ledger = withPeerSelfSuccess(
    steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
  )
  return {
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    create: 'create',
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
    entityTenant: BINDING,
  }
}

const kernel = createKernel()
const settle = (steps: readonly Step[]): CausalProofFacadeResult =>
  kernel.evaluateCausalProof(request(steps))
const cause = (r: CausalProofFacadeResult): string => {
  assert.equal(r.ok, false, JSON.stringify(r))
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, 'causal_boundary_uncontrolled', JSON.stringify(r.unsat))
  return 'cause' in r.unsat ? r.unsat.cause.kind : r.unsat.reason
}
const confirmed = (r: CausalProofFacadeResult): void => {
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(r.ok)
  assert.equal(r.verdict.confirmed, true)
}

describe('QA-CAAB-B entityTenantMiss reads every response header @kernel', () => {
  test('TP: the victim-tenant entity naming the actor tenant on no plane confirms', () => {
    confirmed(settle(round()))
  })

  for (const [label, steps] of [
    [
      'the create Location files the entity INTO the actor tenant inbox',
      round({ create: create({ location: `/api/inboxes/${ACTOR}/notes/n-1` }) }),
    ],
    [
      'a percent-encoded create Location names the actor tenant',
      round({
        create: create({ location: `/api/inboxes/${ACTOR.replace('_', '%5F')}/notes/n-1` }),
      }),
    ],
    [
      "the owner baseline read's response header names the actor tenant",
      round({ baseline: getNote('0', { 'x-tenant-route': ACTOR }) }),
    ],
    [
      "the owner readback's Content-Location names the actor tenant",
      round({ readback: getNote(MINT, { 'content-location': `/api/inboxes/${ACTOR}/n-1` }) }),
    ],
  ] as const) {
    test(`REJECT: ${label}`, () => {
      assert.equal(cause(settle(steps)), 'entity_in_actor_tenant')
    })
  }

  test('TP: a create Location naming only the victim tenant still confirms', () => {
    confirmed(settle(round({ create: create({ location: `/api/tenants/${VICTIM}/notes/n-1` }) })))
  })
})
