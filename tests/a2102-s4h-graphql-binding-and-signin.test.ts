/**
 * Rung 1 ($0, pure, SYNTHETIC app): on one GraphQL endpoint, a refusal naming the same several objects binds to the probe,
 * a flip of one call leaves the reads beside it standing, and calls named after one resource group. An anonymous sign-in
 * may echo what it sent; a signed-in write may not. Every TP comes with its clean twin, through the production index.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import {
  authorityFlipReader,
  authorityFlipsOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  namesSameResource,
  requestObjectOf,
} from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import { targetObjectOf } from '../src/server/verify/policy-corroboration/pre-write-owner.ts'
import {
  protocolArgumentsOf,
  protocolCallOf,
} from '../src/server/verify/policy-corroboration/protocol-call.ts'
import { shownSiblingsOf } from '../src/server/verify/policy-corroboration/sibling-facts.ts'
import { isSignInAnswer } from '../src/server/verify/policy-corroboration/sign-in-answer.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const OWNER = 'principal_a'
const PEER = 'principal_c'
const JSON_TYPE = { 'content-type': 'application/json' }
const FORBIDDEN = { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] }

interface Hit {
  readonly who: string
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly query?: string
  readonly status: number
  readonly body: unknown
}
const post = (who: string, query: string, body: unknown = { data: { ok: true } }): Hit => ({
  ...{ who, method: 'POST', path: '/graphql', query, status: 200, body },
})
const get = (who: string, path: string, status: number, body: unknown = {}): Hit => ({
  ...{ who, method: 'GET', path, status, body },
})
const getQuery = (who: string, query: string, status: number, body: unknown = {}): Hit =>
  get(who, `/graphql?query=${encodeURIComponent(query)}`, status, body)

const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: h.method, path: h.path, status: h.status },
  ...{ actorPersona: h.who, actorTenant: 'tenant-a', stateUniverse: { kind: 'canonical' } },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  ...(h.query === undefined ? {} : { requestBody: JSON.stringify({ query: h.query }) }),
  responseBody: JSON.stringify(h.body),
})

const snapshotOf = (probe: KisFact): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
  facts: [probe],
  personas: [ACTOR, OWNER, PEER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
  claims: { probe: probe.exchangeId, controls: [], anonControls: [], transcript: null },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
})

const rowsOf = (facts: ReadonlyMap<string, KisFact>) =>
  wireSummariesOf(
    [...facts].map(([id, f]) => ({
      ...{ id, forkId: CANONICAL_UNIVERSE, origin: ORIGIN, method: f.method, status: f.status },
      ...{ pathAndQuery: f.path, personaHandle: f.actorPersona },
      ...{ requestHeaders: JSON_TYPE, requestBody: f.requestBody },
      ...{ responseHeaders: JSON_TYPE, responseBody: f.responseBody },
    })),
  )

/** What a case of `probe` shows of `hits`. */
function shownOf(probe: Hit, hits: readonly Hit[]) {
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)]))
  const rows = rowsOf(facts)
  const sent = factOf(probe, 'p', 1)
  const lead = {
    ...{ origin: ORIGIN, method: probe.method },
    pathTemplate: `/graphql#${protocolCallOf(sent)?.opId}`,
  }
  const observedDenials = siblingFactIndexOf({
    identities: new Map([[ACTOR, ['7']]]),
    ...{ rows, flips: authorityFlipReader(rows) },
    routes: ['GET', 'POST'].map(method => ({ origin: ORIGIN, method, pathTemplate: '/graphql' })),
    personas: new Map([ACTOR, OWNER, PEER].map(h => [h, { tenantRef: 'tenant-a' }])),
    readExchange: id => facts.get(id) ?? null,
  })(lead)
  const shown = shownSiblingsOf({ lead, snapshot: snapshotOf(sent), observedDenials })
  return {
    denials: shown.denials.map(d => `${d.scope} ${d.refusedParty}`),
    identity: shown.identityReads.map(r => r.exchangeId),
  }
}

describe('a call that names several objects', () => {
  const SETTLE = post(ACTOR, 'mutation { settle(orderId: 5, transactionId: 9, note: "n") { id } }')
  const voided = (order: number, transaction: number, who = ACTOR): readonly Hit[] => {
    const query = `mutation { void(orderId: ${order}, transactionId: ${transaction}, reason: "r") { id } }`
    return [post(who, query, FORBIDDEN), post(OWNER, query)]
  }

  /** `who` was refused the read of one `field` record that its owner was served. */
  const read = (field: string, id: number, who = ACTOR): readonly Hit[] => {
    const query = `{ ${field}(id: ${id}) { id } }`
    return [post(who, query, FORBIDDEN), post(OWNER, query, { data: { [field]: { id: `${id}` } } })]
  }

  test('TP: a refusal of another call on the same objects is of the probed object, whatever else each sends', () => {
    assert.deepEqual(shownOf(SETTLE, voided(5, 9)).denials, ['same_object self'])
    assert.deepEqual(shownOf(SETTLE, voided(5, 9, PEER)).denials, ['same_object peer'])
  })

  test('CLEAN: one on another pair, or on one of the two for a peer, is not', () => {
    for (const [order, transaction] of [
      [5, 8],
      [6, 9],
    ] as const)
      assert.deepEqual(shownOf(SETTLE, voided(order, transaction)).denials, [])
    assert.deepEqual(shownOf(SETTLE, read('order', 5, PEER)).denials, [])
    assert.deepEqual(shownOf(SETTLE, read('order', 5)).denials, ['parent_object self'])
  })

  test('TP: a refused read of an object nested in the input stands beside a call with an id of its own', () => {
    const probe = post(
      ACTOR,
      'mutation { orderGrantRefundUpdate(id: 3, input: { transactionId: 9 }) { id } }',
    )
    assert.deepEqual(shownOf(probe, read('transaction', 9)).denials, ['parent_object self'])
    assert.deepEqual(shownOf(probe, read('transaction', 8)).denials, [])
  })

  test('each argument is told, and no one of several is the object acted on', () => {
    const argumentsOf = (query: string) => {
      const call = protocolCallOf(factOf(post(ACTOR, query), 'x', 1))
      assert.ok(call !== null)
      const object = requestObjectOf('/graphql', '/graphql', undefined, call)
      return [
        protocolArgumentsOf(call).map(a => `${a.key}=${a.id}`),
        targetObjectOf(object) !== null,
      ]
    }
    assert.deepEqual(argumentsOf(SETTLE.query!), [['orderId=5', 'transactionId=9'], false])
    assert.deepEqual(argumentsOf('mutation { move(id: 5, orderId: 6) { id } }'), [['id=5'], true])
    // A list beside an id, or an id of no stated kind, leaves the objects untold.
    for (const args of ['orderId: 5, itemIds: [1, 2]', 'target: { id: 5 }', 'note: "n"'])
      assert.deepEqual(argumentsOf(`mutation { move(${args}) { id } }`), [[], false], args)
  })
})

describe('a flip of a read', () => {
  const ME = '{ me { id login } }'
  const SELF = { data: { me: { id: '7', login: ACTOR } } }
  const write = post(OWNER, 'mutation { publish { ok } }')
  const RECORDS = '{ records { id } }'
  const LISTED = { data: { records: [{ id: '5' }] } }
  const PROBE = post(ACTOR, 'mutation { updateRecord(recordId: 5) { id } }')
  const flippedBy = (query: string, before: number, after: number): readonly Hit[] => [
    getQuery(ACTOR, query, before, before === 200 ? LISTED : {}),
    write,
    getQuery(ACTOR, query, after, after === 200 ? LISTED : {}),
  ]
  const reachesOf = (hits: readonly Hit[]) =>
    authorityFlipsOf(rowsOf(new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)])))).map(
      f => f.reach,
    )

  test('TP: one of a GraphQL GET leaves the identity read of the same endpoint standing', () => {
    const hits = [...flippedBy(RECORDS, 403, 200), getQuery(ACTOR, ME, 200, SELF)]
    assert.deepEqual(reachesOf(hits), ['exact_target'])
    assert.deepEqual(shownOf(PROBE, hits).identity, ['x3'])
  })

  test('CLEAN: one of that very read still drops it', () => {
    const hits = [getQuery(ACTOR, ME, 403), write, getQuery(ACTOR, ME, 200, SELF)]
    assert.deepEqual(reachesOf(hits), ['exact_target'])
    assert.deepEqual(shownOf(PROBE, hits).identity, [])
  })

  test('CLEAN: one of a REST read still speaks for its whole resource family', () => {
    const hits = [get(ACTOR, '/items/7', 403), write, get(ACTOR, '/items/7', 200)]
    assert.deepEqual(reachesOf(hits), ['resource_family'])
  })
})

describe('the resource two GraphQL calls are about', () => {
  const same = (a: string, b: string, path = '/graphql'): boolean => {
    const answer = namesSameResource(`${path}#gql:${a}`, `/graphql#gql:${b}`)
    assert.equal(namesSameResource(`/graphql#gql:${b}`, `${path}#gql:${a}`), answer, 'symmetric')
    return answer
  }

  test('TP: one is named after the other', () => {
    assert.ok(same('query:record', 'mutation:updateRecord'))
    assert.ok(same('query:order', 'mutation:orderGrantRefundUpdate'))
    assert.ok(same('query:orders', 'mutation:insert_orders'))
  })

  test('CLEAN: a shared verb, a part of a word, or several root fields group nothing', () => {
    assert.ok(!same('mutation:orderUpdate', 'mutation:invoiceUpdate'))
    assert.ok(!same('query:me', 'query:messages'))
    assert.ok(!same('query:order', 'query:reorder'))
    assert.ok(!same('query:order', 'query:invoice,order'))
    assert.ok(!same('query:order', 'mutation:orderUpdate', '/admin'))
    assert.ok(!namesSameResource('/graphql', '/graphql#gql:query:order'))
  })
})

describe('an answer that signs a persona in', () => {
  const answer = (sent: object, stated: object, sender: Partial<KisFact>): KisFact => ({
    ...factOf({ ...get(ACTOR, '/session', 200, { user: stated }), method: 'POST' }, 's', 1),
    requestBody: JSON.stringify(sent),
    responseHeaders: { ...JSON_TYPE, 'set-cookie': 'sid=issued-1; Path=/; HttpOnly' },
    ...sender,
  })
  const signsIn = (f: KisFact): boolean => isSignInAnswer(snapshotOf(f), ACTOR, f)
  const SENT = { login: ACTOR, channel: 'web-shop' }
  const STATED = { login: ACTOR, channel: 'web-shop', role: 'member' }

  test('TP: an anonymous one may echo an argument that is no identity', () => {
    assert.equal(signsIn(answer(SENT, STATED, { isAnonymous: true })), true)
    assert.equal(signsIn(answer(SENT, STATED, { actorPersona: null, isAnonymous: true })), true)
  })

  test('CLEAN: a signed-in profile update that sets a cookie and echoes its role is none', () => {
    const update = { login: ACTOR, role: 'admin' }
    assert.equal(signsIn(answer(update, update, {})), false)
    assert.equal(signsIn(answer(update, update, { isAnonymous: false })), false)
    // A capsule that names no sender does not show an anonymous one.
    const unknown = { actorPersona: null, anonServeEligibility: 'actorless_capsule' } as const
    assert.equal(signsIn(answer(update, update, unknown)), false)
  })

  test('CLEAN: an anonymous one naming another persona, or none, is none', () => {
    const anonymous = { isAnonymous: true }
    assert.equal(signsIn(answer(SENT, { ...STATED, manager: OWNER }, anonymous)), false)
    assert.equal(signsIn(answer({ channel: 'web' }, { channel: 'web' }, anonymous)), false)
  })
})
