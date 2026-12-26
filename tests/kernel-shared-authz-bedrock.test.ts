/**
 * W0 shared AuthZ bedrock: every leaf extracted into `support/shared-authz-bedrock.ts` and `causal/db-row-frame.ts` is
 * the ONE implementation behind its former module path, and keeps the readings its callers rest on.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import * as frame from '../src/server/kernel/causal/db-row-frame.ts'
import * as runVetoes from '../src/server/kernel/causal/db-row-diff-run-vetoes.ts'
import * as custodyView from '../src/server/kernel/evidence-view/custody-view.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import * as visibility from '../src/server/kernel/oracles/tenancy-visibility.ts'
import * as capabilityLattice from '../src/server/kernel/support/capability-lattice.ts'
import { hostSpanOf } from '../src/server/kernel/support/host-order.ts'
import * as idPlane from '../src/server/kernel/support/object-binding-id-plane.ts'
import * as bindingScope from '../src/server/kernel/support/object-binding-scope.ts'
import * as premiseKit from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import * as principal from '../src/server/kernel/support/rbac-wire-principal.ts'
import * as bedrock from '../src/server/kernel/support/shared-authz-bedrock.ts'
import * as wirePrimitives from '../src/server/kernel/support/tenancy-wire-primitives.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ex = (over: Partial<OracleExchangeLike> & { exchangeId: string }): OracleExchangeLike => ({
  seq: 1,
  origin: 'http://127.0.0.1:4410',
  method: 'GET',
  path: '/api/items',
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  actorPersona: 'member',
  actorTenant: 'tenant-a',
  ...over,
})
const factOf = (x: OracleExchangeLike): FactExchange => {
  const f = bedrock.buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))
  assert.ok(f)
  return f
}
const post = (exchangeId: string, body: string, contentType = 'application/json'): FactExchange =>
  factOf(
    ex({
      exchangeId,
      method: 'POST',
      path: '/api/items/read',
      requestHeaders: { 'content-type': contentType },
      requestBody: body,
    }),
  )

test('each former module path hands out the bedrock leaf itself (no second implementation)', () => {
  assert.equal(visibility.buildOracleFactGraph, bedrock.buildOracleFactGraph)
  assert.equal(visibility.sameConcreteObject, bedrock.sameConcreteObject)
  assert.equal(wirePrimitives.sealFactTranscript, bedrock.sealFactTranscript)
  assert.equal(idPlane.idTokens, bedrock.idTokens)
  assert.equal(bindingScope.isSmallIntKey, bedrock.isSmallIntKey)
  assert.equal(premiseKit.readOwnPrimaryId, bedrock.readOwnPrimaryId)
  assert.equal(premiseKit.isSerialEntityId, bedrock.isSerialEntityId)
  assert.equal(principal.canonicalCustodyAnchors, bedrock.canonicalCustodyAnchors)
  assert.equal(capabilityLattice.hasAmbiguousQuerySyntax, bedrock.hasAmbiguousQuerySyntax)
  assert.equal(custodyView.sealFactCustodyView, bedrock.sealFactCustodyView)
  assert.equal(runVetoes.armPlace, frame.armPlace)
  assert.equal(runVetoes.before, frame.before)
  assert.equal(runVetoes.snapPlace, frame.snapPlace)
})

test('id tokens, small-integer keys and primary ids keep their floors', () => {
  assert.deepEqual(bedrock.idTokens('/items/42?ref=ab-7_c&name=plain&x=-9'), ['42', 'ab-7_c'])
  assert.deepEqual(bedrock.idTokens(''), [])
  for (const key of ['7', '123456789012345']) assert.equal(bedrock.isSmallIntKey(key), true, key)
  for (const key of ['1234567890123456', '07', '-7', '7a', '', 7, null])
    assert.equal(bedrock.isSmallIntKey(key), false, String(key))
  assert.equal(bedrock.readOwnPrimaryId({ id: 7 }), '7')
  assert.equal(bedrock.readOwnPrimaryId({ id: 0, uuid: 'row-0001' }), 'row-0001')
  assert.equal(bedrock.readOwnPrimaryId({ ownerId: 'row-0001' }), null)
  assert.equal(bedrock.readOwnPrimaryId({ id: 'x'.repeat(129) }), null)
})

test('custody anchors are normalized, deduplicated, sorted and never an excluded value', () => {
  assert.deepEqual(
    bedrock.canonicalCustodyAnchors(
      ['Zed@app.test', 'zed@app.test', 'tenant-a', 'x', null, 'abc'],
      ['tenant-a'],
    ),
    ['abc', 'zed@app.test'],
  )
  assert.deepEqual(bedrock.canonicalCustodyAnchors(null), [])
})

test('ambiguous query spellings are never folded', () => {
  assert.equal(
    bedrock.hasAmbiguousQuerySyntax('a=1&b=2', [
      ['a', '1'],
      ['b', '2'],
    ]),
    false,
  )
  assert.equal(bedrock.hasAmbiguousQuerySyntax('a', [['a', '']]), true)
  assert.equal(
    bedrock.hasAmbiguousQuerySyntax('v.a=1&v[a]=2', [
      ['v.a', '1'],
      ['v[a]', '2'],
    ]),
    true,
  )
})

test('a sealed transcript reads whole, and a refused seal is null', () => {
  const f = factOf(ex({ exchangeId: 'a', responseBody: '{"k":1}' }))
  const view = bedrock.sealFactTranscript([f])
  assert.ok(view)
  const ref = view.ref(f.exchangeId)
  assert.ok(!('kind' in ref))
  const text = view.rawBodyText(ref, 'response')
  assert.ok(!('kind' in text))
  assert.equal(view.read(text), '{"k":1}')
  assert.equal(bedrock.sealFactTranscript([f, f]), null)
})

test('a repeated exchange dedups across header-name case, and a conflicting repeat fails closed', () => {
  const graph = (second: Partial<OracleExchangeLike>) =>
    bedrock.buildOracleFactGraph([
      ex({ exchangeId: 'a', requestHeaders: { 'X-Trace': '1' } }),
      ex({ exchangeId: 'a', requestHeaders: { ' x-trace': '1' }, ...second }),
    ])
  const same = graph({})
  assert.equal(same.exchanges.length, 1)
  assert.equal(same.integrity.ok, true)
  assert.equal(graph({ requestHeaders: { 'x-trace': '2' } }).integrity.ok, false)
})

test('FP twin: a control whose body addresses another object never binds the probe', () => {
  const probe = post('probe', '{"itemId":"item-0001"}')
  const ids = ['item-0001']
  assert.equal(bedrock.sameConcreteObject(post('c1', '{"itemId":"item-0002"}'), probe, ids), false)
  assert.equal(
    bedrock.sameConcreteObject(post('c2', '{"itemId":"item-0001"}', 'text/plain'), probe, ids),
    false,
    'the same bytes under another media type',
  )
  assert.equal(
    bedrock.sameConcreteObject(
      post('c3', '{"itemId":9007199254740993}'),
      post('p3', '{"itemId":9007199254740992}'),
      ['9007199254740992'],
    ),
    false,
    'unsafe integers that collide after JSON parsing',
  )
})

test('TP twin: a control sending the same object body still binds the probe', () => {
  const probe = post('probe', '{"itemId":"item-0001","view":"full"}')
  const control = post('control', '{ "view": "full", "itemId": "item-0001" }')
  assert.equal(bedrock.sameConcreteObject(control, probe, ['item-0001']), true)
})

test('db-row places order only stamped, strictly separated spans', () => {
  const arm = (hostOrder: unknown): CustodyArm => ({ fact: { hostOrder } }) as unknown as CustodyArm
  const snap = (startOrder: number, endOrder: number): HostDbRowSnapshotFact =>
    ({ span: { startOrder, endOrder } }) as unknown as HostDbRowSnapshotFact
  const [s, a] = [frame.snapPlace(snap(1, 2)), frame.armPlace(arm({ sent: 3, done: 5 }))]
  assert.deepEqual(s, { span: hostSpanOf(1, 2) })
  assert.equal(frame.before(s, a), true)
  assert.equal(frame.before(a, s), false)
  assert.equal(frame.before(a, frame.snapPlace(snap(5, 6))), false, 'an equal stamp is no order')
  assert.equal(frame.before(s, frame.armPlace(arm(undefined))), false, 'an unstamped arm')
  assert.equal(
    frame.before(s, frame.armPlace(arm({ sent: 9, done: 7 }))),
    false,
    'an inverted span',
  )
  assert.equal(frame.notAfter(2, 2), true)
  assert.equal(frame.notAfter(2, 3), true)
  assert.equal(frame.notAfter(3, 2), false)
  assert.equal(frame.notAfter(Number.NaN, 3), false)
})
