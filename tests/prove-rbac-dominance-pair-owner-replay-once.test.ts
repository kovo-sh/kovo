/**
 * Rung-1 (<5s, $0, no network) pin: ONE owner-replay capability per run. The dominance pairing and the
 * `collection_read_gate` owner replay share {@link replayReadAsOwner}'s once-per-run set, so a write probe whose round
 * carries the member's parent-collection `403` sends the owner `GET` of that collection exactly once, even when the
 * owner is refused (`denied`) and the round stays unresolved. The one re-send is P31: a served listing is refreshed once
 * per probed item it omits.
 */
import { newRoleWitnessAttempts } from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import { NO_FRAMING_HEADERS } from '../src/server/core/http/framing-headers.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { replayCollectionGateOwner } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import {
  brokerDominancePair,
  replayReadAsOwner,
  type ReplayPurpose,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4418'
const TENANT = 'tenant-a'
const COLLECTION = '/api/items'
const ITEM = `${COLLECTION}/it_7`
const personas = [
  { id: 'owner', tenant: TENANT, role: 'admin' },
  { id: 'member', tenant: TENANT, role: 'member' },
]
const outranksProbe = (p: string): boolean => p === 'owner'

function roundEx(
  exchangeId: string,
  actorPersona: string,
  method: string,
  pathAndQuery: string,
  status: number,
): RecordedProveExchange {
  return {
    exchangeId,
    seq: 1,
    origin: ORIGIN,
    method,
    path: pathAndQuery.split('?', 1)[0],
    pathAndQuery,
    query: {},
    rawRequestUrl: pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestBody: undefined,
    requestJson: undefined,
    requestHeaders: { accept: 'application/json' },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    responseJson: {},
    actorPersona,
    actorTenant: TENANT,
    actorRole: personas.find(p => p.id === actorPersona)?.role ?? null,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: [],
  } as RecordedProveExchange
}

test('a denied dominance replay of the parent collection is never re-sent by the collection-gate replay', async () => {
  const sent: AliveProbeRequest[] = []
  const port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }> = {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async req => {
      sent.push(req)
      return {
        exchangeId: `owner-${sent.length}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: 403,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"error":"forbidden"}',
        timestampMs: sent.length,
      } satisfies RecordedRequestExchange
    },
  }
  const probe = roundEx('r-probe', 'member', 'PUT', ITEM, 200)
  const exchanges = [roundEx('r-list', 'member', 'GET', `${COLLECTION}?size=5`, 403), probe]
  const attempts = newRoleWitnessAttempts()
  const pair = await brokerDominancePair({
    attempts,
    port,
    roleWitnesses: { kind: 'unavailable', reason: 'test_round_only' },
    probe,
    exchanges,
    peers: ['owner'],
    scope: 'any_template',
    outranksProbe,
    onCounter: () => {},
  })
  assert.deepEqual(pair, { kind: 'denied', sent: 1 })
  const replay = await replayCollectionGateOwner({
    attempts,
    port,
    probe,
    exchanges,
    tenant: TENANT,
    transcript: [],
    witnesses: [],
    personas,
    actor: personas[1]!,
    outranksProbe,
  })
  assert.deepEqual(replay, { kind: 'skipped', reason: 'already_replayed' })
  assert.deepEqual(
    sent.map(r => [r.method, r.credKey, r.pathAndQuery]),
    [['GET', 'owner', `${COLLECTION}?size=5`]],
  )
  // A second dominance pass in the same run finds nothing left to replay.
  const again = await brokerDominancePair({
    attempts,
    port,
    roleWitnesses: { kind: 'unavailable', reason: 'test_round_only' },
    probe,
    exchanges,
    peers: ['owner'],
    scope: 'any_template',
    outranksProbe,
    onCounter: () => {},
  })
  assert.deepEqual(again, { kind: 'no_candidates' })
  assert.equal(sent.length, 1)
})

function ownerPort(
  sent: AliveProbeRequest[],
): Extract<RbacMemberAlivePort, { readonly kind: 'bound' }> {
  return {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async req => {
      sent.push(req)
      return {
        exchangeId: `owner-${sent.length}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: 403,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"error":"forbidden"}',
        timestampMs: sent.length,
      } satisfies RecordedRequestExchange
    },
  }
}

/**
 * The member's dominance read `403`, calibrated for role dominance (Object-ACL Separation): an object-scoped read is
 * refused uniformly across two distinct attested owners (each served their own instance), else it never replays.
 */
function calibrated(dominanceRead: string): RecordedProveExchange[] {
  const refused = roundEx('d-list', 'member', 'GET', dominanceRead, 403)
  if (!dominanceRead.startsWith('/api/orgs/')) return [refused]
  const other = '/api/orgs/303/items'
  return [
    refused,
    roundEx('d-list-2', 'member', 'GET', other, 403),
    roundEx('d-own-1', 'peer-b', 'GET', dominanceRead, 200),
    roundEx('d-own-2', 'peer-c', 'GET', other, 200),
  ]
}

for (const [label, dominanceRead, gateCollection, gateRead] of [
  // Same collection template under two concrete parent IDs: the first replay's witness is no prefix of the second probe.
  ['sibling parent id', '/api/orgs/101/items', '/api/orgs/202/items', '/api/orgs/202/items'],
  // Same parent template, different query variant: the ledger pairs on the exact pathAndQuery.
  ['query variant', `${COLLECTION}?page=1`, COLLECTION, `${COLLECTION}?size=5`],
] as const) {
  test(`a dominance replay of a ${label} never blocks the collection gate's exact-request replay`, async () => {
    const sent: AliveProbeRequest[] = []
    const port = ownerPort(sent)
    const attempts = newRoleWitnessAttempts()
    const domProbe = roundEx('d-probe', 'member', 'PUT', '/api/elsewhere/1/x/2', 200)
    const pair = await brokerDominancePair({
      attempts,
      port,
      roleWitnesses: { kind: 'unavailable', reason: 'test_round_only' },
      probe: domProbe,
      exchanges: [...calibrated(dominanceRead), domProbe],
      peers: ['owner'],
      scope: 'any_template',
      outranksProbe,
      onCounter: () => {},
    })
    assert.deepEqual(pair, { kind: 'denied', sent: 1 })
    const probe = roundEx('g-probe', 'member', 'PUT', `${gateCollection}/it_7`, 200)
    const replay = await replayCollectionGateOwner({
      attempts,
      port,
      probe,
      exchanges: [roundEx('g-list', 'member', 'GET', gateRead, 403), probe],
      tenant: TENANT,
      transcript: [],
      witnesses: [],
      personas,
      actor: personas[1]!,
      outranksProbe,
    })
    assert.equal(replay.kind, 'sent')
    assert.deepEqual(
      sent.map(r => [r.method, r.credKey, r.pathAndQuery]),
      [
        ['GET', 'owner', dominanceRead],
        ['GET', 'owner', gateRead],
      ],
    )
  })
}

test('a served listing is refreshed once per item it omits; a carried item and a bare outcome never re-send', async () => {
  const sent: AliveProbeRequest[] = []
  const rows = [{ id: 'it_1' }]
  const port: Extract<RbacMemberAlivePort, { readonly kind: 'bound' }> = {
    ...ownerPort([]),
    send: async req => {
      sent.push(req)
      return {
        exchangeId: `owner-${sent.length}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ items: rows }),
        timestampMs: sent.length,
      } satisfies RecordedRequestExchange
    },
  }
  const attempts = newRoleWitnessAttempts()
  const replay = async (purpose: ReplayPurpose) => {
    const read = { pathAndQuery: COLLECTION, framingHeaders: NO_FRAMING_HEADERS }
    const base = { attempts, port, origin: ORIGIN, owner: 'owner', read }
    return (await replayReadAsOwner({ ...base, purpose })).kind
  }
  const lists = (itemId: string): ReplayPurpose => ({ kind: 'lists_item', itemId })
  assert.equal(await replay(lists('it_1')), 'sent')
  assert.equal(await replay({ kind: 'outcome' }), 'already_replayed')
  assert.equal(await replay(lists('it_1')), 'already_replayed')
  rows.push({ id: 'it_7' })
  assert.equal(await replay(lists('it_7')), 'sent', 'minted since the first listing')
  assert.equal(await replay(lists('it_7')), 'already_replayed')
  assert.equal(await replay(lists('it_9')), 'sent', 'one send is spent on an item never listed')
  assert.equal(await replay(lists('it_9')), 'already_replayed')
  assert.equal(sent.length, 3)
})
