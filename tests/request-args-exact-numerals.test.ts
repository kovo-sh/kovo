/**
 * W3-06 (rung 1, pure): two requests naming adjacent 64-bit ids never name one object, whatever carries the id, and the
 * same id still does. Both ids round to the double 9007199254740992.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { readRequestArgs } from '../src/server/protocol/request-args-reading.ts'
import {
  argumentValuesOf,
  decodedRequestOf,
  namesProbedObject,
  probedObjectOf,
  wirePeerDenialsOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const MINE = '9007199254740993'
const PEERS = '9007199254740992'
const JSON_TYPE = { 'content-type': 'application/json' }

type Carrier = (id: string) => Pick<ProtocolRequestInput, 'path' | 'body'> & { method: string }
const post = (path: string, body: string) => ({ method: 'POST', path, body })
const query = (id: string): string => `{ invoice(id: ${id}) { total } }`

const CARRIERS: Readonly<Record<string, Carrier>> = {
  'REST field': id => post('/api/search', `{"filter":{"a/b":[1,${id}]}}`),
  'REST document': id => post('/api/search', `[${id}]`),
  'REST scalar root': id => post('/api/search', id),
  'JSON-RPC params': id =>
    post('/rpc', `{"jsonrpc":"2.0","id":1,"method":"invoice.get","params":{"id":${id}}}`),
  'tRPC GET input': id => ({ method: 'GET', path: `/api/trpc/invoice.get?input=${id}` }),
  'tRPC body': id => post('/api/trpc/invoice.get', `{"json":{"id":${id}}}`),
  'GraphQL variable': id =>
    post(
      '/graphql',
      `{"query":"query($id: Int) { invoice(id: $id) { total } }","variables":{"id":${id}}}`,
    ),
  'GraphQL inline literal': id => post('/graphql', JSON.stringify({ query: query(id) })),
  'GraphQL GET': id => ({
    method: 'GET',
    path: `/graphql?query=${encodeURIComponent(query(id))}`,
  }),
  'WebSocket text frame': id => ({
    method: 'WS',
    path: '/live',
    body: JSON.stringify({ textFrames: [`{"type":"open","id":${id}}`] }),
  }),
}

/** A served reply in the envelope of the carrier's own protocol. */
const servedBy = (name: string): string => {
  if (name.startsWith('GraphQL')) return '{"data":{"invoice":{"total":41}}}'
  if (name.startsWith('tRPC')) return '{"result":{"data":{"total":41}}}'
  return name.startsWith('JSON-RPC')
    ? '{"jsonrpc":"2.0","id":1,"result":{"total":41}}'
    : '{"id":9,"total":41}'
}

const factOf = (carrier: Carrier, id: string, over: Partial<KisFact> = {}): KisFact => {
  const { method, path, body } = carrier(id)
  const [route = '', search] = path.split('?')
  return {
    origin: 'http://app-a.test',
    exchangeId: 'probe',
    seq: 2,
    method,
    path: route,
    requestHeaders: JSON_TYPE,
    ...(search === undefined ? {} : { query: Object.fromEntries(new URLSearchParams(search)) }),
    ...(body === undefined ? {} : { requestBody: body }),
    status: 200,
    responseHeaders: JSON_TYPE,
    responseBody: '{"id":9,"total":41}',
    actorPersona: 'member_a',
    actorTenant: 't-a',
    actorRole: 'member',
    isAnonymous: false,
    ...over,
  }
}
const refusedPeer = (carrier: Carrier, id: string): KisFact =>
  factOf(carrier, id, { exchangeId: 'peer', seq: 0, actorPersona: 'member_b', status: 403 })
const snapshotOf = (peer: KisFact, probe: KisFact) => ({
  ...exportSnapshotOf([peer, probe, ...rankedAbove(peer, probe)], 'probe'),
  opId: decodedRequestOf(probe).opId,
})

describe('adjacent 64-bit ids', () => {
  for (const [name, carrier] of Object.entries(CARRIERS)) {
    const probe = factOf(carrier, MINE, { responseBody: servedBy(name) })

    test(`clean twin, ${name}: a peer refused the adjacent id restricts nobody here`, () => {
      const peer = refusedPeer(carrier, PEERS)
      const snapshot = snapshotOf(peer, probe)
      assert.equal(namesProbedObject(snapshot, peer, probe), false)
      assert.equal(wirePeerDenialsOf(snapshot, probe).length, 0)
    })

    test(`TP, ${name}: a peer refused the same id still restricts the probe`, () => {
      const peer = refusedPeer(carrier, MINE)
      const snapshot = snapshotOf(peer, probe)
      assert.equal(namesProbedObject(snapshot, peer, probe), true)
      assert.equal(wirePeerDenialsOf(snapshot, probe).length, 1)
    })
  }

  test('the object key of a multiplexed call holds the id as sent', () => {
    const rpc = CARRIERS['JSON-RPC params']!
    const keyOf = (id: string): string => {
      const fact = factOf(rpc, id)
      const object = probedObjectOf(exportSnapshotOf([fact], 'probe'), fact)
      return object.kind === 'args' ? object.key : assert.fail('expected decoded arguments')
    }
    assert.notEqual(keyOf(MINE), keyOf(PEERS))
    assert.deepEqual([...argumentValuesOf(keyOf(MINE))], [MINE])
    assert.notEqual(keyOf(MINE), keyOf(`"${MINE}"`), 'a string id is another wire value')
  })
})

describe('readRequestArgs', () => {
  const read = (req: ProtocolRequestInput) => readRequestArgs(req, decodeProtocolRequest(req))
  const rest = (body: unknown) =>
    read({ method: 'POST', path: '/api/search', headers: JSON_TYPE, body })

  test('names each rounded number by its pointer into the arguments', () => {
    const r = rest(`{"filter":{"a/b":[1,${MINE}]},"note":"id ${MINE} [x]","rate":0.1}`)
    assert.equal(r.kind, 'lossy_numerals')
    assert.deepEqual(r.kind === 'lossy_numerals' && [...r.exact], [['/filter/a~1b/1', MINE]])
    const fraction = '0.1000000000000000000000001'
    const f = rest(`{"rate":${fraction}}`)
    assert.deepEqual(f.kind === 'lossy_numerals' && [...f.exact], [['/rate', fraction]])
  })

  test('ordinary arguments are complete and unchanged', () => {
    assert.deepEqual(rest(`{"id":7,"ref":"${MINE}"}`), {
      kind: 'complete',
      args: { id: 7, ref: MINE },
    })
    const deep = `{"id":7,"n":${'['.repeat(50_000)}${']'.repeat(50_000)}}`
    assert.equal(rest(deep).kind, 'complete')
  })

  test('a number whose wire text is unknown, or a body with no whole reading, is undecodable', () => {
    assert.equal(rest({ id: Number(MINE) }).kind, 'undecodable')
    assert.equal(rest({ id: 7 }).kind, 'complete')
    assert.equal(rest(`{"id":${MINE}`).kind, 'undecodable')
    const packet = (id: string) =>
      read({
        method: 'POST',
        path: '/socket.io/?EIO=4&transport=polling&sid=s',
        body: `42["open",{"id":${id}}]`,
      })
    assert.equal(packet('7').kind, 'complete')
    assert.equal(packet(MINE).kind, 'undecodable')
  })
})
