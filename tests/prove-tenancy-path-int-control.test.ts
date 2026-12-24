/**
 * The tenancy small-int path unissued-id control (`prove-tenancy-path-int-control.ts`): its premise arms only a write
 * round whose owner create named a small-int id solely in its custodied created `Location` and the probe addresses it
 * by path segment; the planned control is the prober's verbatim probe replay with ONLY that segment swapped to a
 * never-served integer and every host mint blanked; the unified planner arms it for an authenticated prober only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { planNegControls } from '../src/server/verify/coding-prove/prove-neg-control-planner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  planSmallIntPathControl,
  smallIntPathControlPremiseOf,
  type SmallIntPathControlPremise,
} from '../src/server/verify/coding-prove/prove-tenancy-path-int-control.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const OWNER = { victimCanary: 'kovo_tc_5f0e1d2c3b4a59687766554433221100', baselineId: null }

function exchange(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId: 'ex-probe',
    seq: 3,
    origin: ORIGIN,
    method: 'PUT',
    path: '/records/1001',
    pathAndQuery: '/records/1001',
    query: {},
    rawRequestUrl: `${ORIGIN}/records/1001`,
    rawRequestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: '{"body":"MUTATIONxyz"}',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"body":"MUTATIONxyz"}',
    requestJson: { body: 'MUTATIONxyz' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"1001","body":"MUTATIONxyz"}',
    responseJson: { id: '1001', body: 'MUTATIONxyz' },
    actorPersona: 'attacker',
    actorTenant: 't-b',
    actorRole: null,
    credentialFingerprint: 'fp-attacker',
    usedHandles: [],
    ...over,
  }
}

/** The owner's empty-body `201 Created` naming its object only in a custodied `Location`. */
const locationCreate = (location: string): RecordedProveExchange =>
  exchange({
    exchangeId: 'ex-create',
    seq: 1,
    method: 'POST',
    path: '/records',
    pathAndQuery: '/records',
    status: 201,
    responseHeaders: { location },
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'owner',
    actorTenant: 't-a',
    credentialFingerprint: 'fp-owner',
    headerCustody: { locationCount: 1, headerTruncated: false },
  })

const mintState = (plaintexts: readonly string[]): RoundState =>
  ({
    mints: new Map(plaintexts.map((p, i) => [`h${i}`, { kind: 'mutationCanary', plaintext: p }])),
  }) as unknown as RoundState

describe('small-int path control premise', () => {
  const probe = exchange()

  test('a write whose Location-named small int the probe addresses by path arms the control', () => {
    assert.deepEqual(
      smallIntPathControlPremiseOf('write', locationCreate('/records/1001'), probe, OWNER),
      {
        kind: 'small_int',
        victimId: '1001',
      },
    )
  })

  test('read / delete rounds, a JSON-only create, a missing setup or an opaque id arm nothing', () => {
    const create = locationCreate('/records/1001')
    assert.deepEqual(smallIntPathControlPremiseOf('read', create, probe, OWNER), { kind: 'none' })
    assert.deepEqual(smallIntPathControlPremiseOf('delete', create, probe, OWNER), { kind: 'none' })
    assert.deepEqual(smallIntPathControlPremiseOf('write', undefined, probe, OWNER), {
      kind: 'none',
    })
    const jsonCreate = exchange({ exchangeId: 'ex-create', method: 'POST', status: 201 })
    assert.deepEqual(smallIntPathControlPremiseOf('write', jsonCreate, probe, OWNER), {
      kind: 'none',
    })
    const opaque = exchange({ path: '/records/r_9f2c', pathAndQuery: '/records/r_9f2c' })
    const opaqueCreate = locationCreate('/records/r_9f2c')
    assert.deepEqual(smallIntPathControlPremiseOf('write', opaqueCreate, opaque, OWNER), {
      kind: 'none',
    })
  })

  test('an uncustodied Location never names the id', () => {
    const { headerCustody: _custody, ...bare } = locationCreate('/records/1001')
    assert.deepEqual(smallIntPathControlPremiseOf('write', bare, probe, OWNER), { kind: 'none' })
  })
})

describe('small-int path control plan', () => {
  const premise = { kind: 'small_int', victimId: '1001' } as const
  const draw = () => 555555

  test('swaps only the id segment, keeps the query, blanks host mints, tags the control', () => {
    const probe = exchange({
      path: '/orgs/7/records/1001',
      pathAndQuery: '/orgs/7/records/1001?view=full',
    })
    const plan = planSmallIntPathControl(premise, probe, [probe], mintState(['MUTATIONxyz']), draw)
    assert.ok(plan.kind === 'send', JSON.stringify(plan))
    assert.equal(plan.persona, 'attacker')
    assert.equal(plan.request.url, `${ORIGIN}/orgs/7/records/555555?view=full`)
    assert.equal(plan.request.method, 'PUT')
    assert.equal(plan.request.body, '{"body":""}')
    assert.equal(plan.request.role, 'control')
  })

  test('fails closed when the id is not exactly one path segment or recurs in the query', () => {
    const twice = exchange({ path: '/a/1001/b/1001', pathAndQuery: '/a/1001/b/1001' })
    const inQuery = exchange({ pathAndQuery: '/records/1001?ref=1001' })
    for (const probe of [twice, inQuery])
      assert.deepEqual(planSmallIntPathControl(premise, probe, [probe], mintState([]), draw), {
        kind: 'skipped',
        reason: 'id_not_single_path_segment',
      })
  })

  test('an opaque body or a drawn id any response served is skipped', () => {
    const opaque = exchange({ requestHeaders: { 'content-type': 'text/plain' }, requestBody: 'x' })
    assert.deepEqual(planSmallIntPathControl(premise, opaque, [opaque], mintState([]), draw), {
      kind: 'skipped',
      reason: 'unrewritable_body',
    })
    const probe = exchange()
    const served = exchange({ exchangeId: 'ex-list', responseBody: '[{"id":555555}]' })
    assert.deepEqual(
      planSmallIntPathControl(premise, probe, [probe, served], mintState([]), draw),
      {
        kind: 'skipped',
        reason: 'drawn_id_served',
      },
    )
  })

  test('no premise, no control', () => {
    const probe = exchange()
    const plan = planSmallIntPathControl({ kind: 'none' }, probe, [probe], mintState([]), draw)
    assert.deepEqual(plan, { kind: 'skipped', reason: 'not_small_int' })
  })
})

describe('unissued-id control plan', () => {
  const probe = exchange()
  const kinds = (over: Partial<RecordedProveExchange>, premise: SmallIntPathControlPremise) =>
    planNegControls({
      family: 'tenancy_unissued_id',
      probe: { ...probe, ...over },
      premise,
    }).map(a => a.kind)

  test('a small-int premise plans one arm; no premise or an anonymous probe plans none', () => {
    assert.deepEqual(kinds({}, { kind: 'small_int', victimId: '1001' }), [
      'small_int_path_unissued',
    ])
    assert.deepEqual(kinds({}, { kind: 'none' }), [])
    const anon = { actorPersona: 'anonymous', actorTenant: null, credentialFingerprint: null }
    assert.deepEqual(kinds(anon, { kind: 'small_int', victimId: '1001' }), [])
  })
})
