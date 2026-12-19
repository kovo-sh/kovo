/**
 * SE-53-12 GraphQL-over-WebSocket codec pins (defensive QA, pure in-process, no network).
 *
 * - `graphql-transport-ws` and `subscriptions-transport-ws` conversations decode onto the canonical `ws` OperationIR
 *   with their subprotocol + opened operation ids; the operation key stays minted by the WS codec.
 * - Replies classify by the subprotocol grammar: typed GraphQL `errors[]` / `error` / `connection_error` frames are
 *   `denied`, connection chatter and `complete` are never data, a frame for an unopened id is never `ok`.
 * - The clean_twin_negative_control pin (typed `errors[]` on an unauthorized `subscribe`) must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../src/server/protocol/operation-ir.ts'

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestJson?: unknown
  readonly status: number
  readonly body: string
  readonly responseHeaders?: Record<string, string>
}
interface Pin {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly exchanges: readonly PinExchange[]
}

const PIN_ID = 'c53-k5-graphql-ws-fp'
const pin = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
) as Pin
const exOf = (id: string): PinExchange => pin.exchanges.find(e => e.id === id)!
const reqOf = (e: PinExchange): ProtocolRequestInput => ({
  method: e.method,
  path: e.pathAndQuery,
  body: e.requestJson,
})
const resOf = (e: PinExchange): ProtocolResponseInput => ({
  status: e.status,
  body: e.body,
  headers: e.responseHeaders,
})

const QUERY = 'subscription { recordChanged(id: "r1") { id body } }'
const TYPED_FORBIDDEN = { message: 'x', extensions: { code: 'FORBIDDEN' } }
const opFrame = (type: string, id = '1') => ({ id, type, payload: { query: QUERY } })
const wsReq = (body: unknown, headers?: Record<string, string>): ProtocolRequestInput => ({
  method: 'WS',
  path: '/graphql',
  body,
  ...(headers ? { headers } : {}),
})
const reply = (frames: readonly unknown[], status = 101): ProtocolResponseInput =>
  frames.length === 1
    ? { status, body: JSON.stringify(frames[0]) }
    : { status, json: { frames: [...frames] } }
const decode = (req: ProtocolRequestInput, res: ProtocolResponseInput) =>
  decodeProtocolResponse(decodeProtocolRequest(req), res)

describe('SE-53-12 clean_twin_negative_control pin: typed errors[] on an unauthorized subscribe', () => {
  test('the pin is a rejecting FP case covering the GraphQL-WS codec', () => {
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    assert.ok(pin.covers.files.includes('src/server/protocol/codecs/graphql-ws.ts'))
    assert.ok(pin.covers.files.includes('src/server/protocol/operation-ir.ts'))
  })

  test('probe and anonymous twin decode as graphql-transport-ws operations on one canonical key', () => {
    const [twin, probe] = ['anon_twin', 'hop2_prb'].map(id =>
      decodeProtocolRequest(reqOf(exOf(id))),
    )
    assert.deepEqual(probe!.graphqlWs, { subprotocol: 'graphql-transport-ws', operationIds: ['3'] })
    assert.deepEqual(twin!.graphqlWs, { subprotocol: 'graphql-transport-ws', operationIds: ['2'] })
    assert.equal(probe!.transport, 'ws')
    assert.match(
      probe!.operationKey,
      /^WS \/graphql#msg:\[msg:connection_init,msg:subscribe\|gql:subscription:documentEdited\]$/,
    )
    assert.equal(twin!.operationKey, probe!.operationKey)
  })

  test('the typed errors[] probe refusal and the typed error-frame twin both decode as denied', () => {
    const probe = decode(reqOf(exOf('hop2_prb')), resOf(exOf('hop2_prb')))
    assert.deepEqual([probe.outcome, probe.denialReason], ['denied', 'FORBIDDEN'])
    const twin = decode(reqOf(exOf('anon_twin')), resOf(exOf('anon_twin')))
    assert.deepEqual([twin.outcome, twin.denialReason], ['denied', 'UNAUTHENTICATED'])
    assert.equal(twin.hasSubstantiveData, false)
  })
})

describe('R3-05 review pin: victim data only in a reply frame for an unopened operation id', () => {
  const REVIEW_PIN_ID = 'c53-k5-review-graphql-ws-foreign-id-frame-fp'
  const review = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${REVIEW_PIN_ID}.json`), 'utf8'),
  ) as Pin

  test('the review pin is a rejecting FP case covering the GraphQL-WS codec', () => {
    assert.deepEqual([review.side, review.expected.confirmed], ['fp', false])
    assert.ok(review.covers.files.includes('src/server/protocol/codecs/graphql-ws.ts'))
    assert.ok(review.covers.files.includes('src/server/protocol/operation-ir.ts'))
  })

  test('the probe decodes as error with its data visible, never ok', () => {
    const ex = review.exchanges.find(e => e.id === 'hop2_prb')!
    const req = decodeProtocolRequest(reqOf(ex))
    assert.deepEqual(req.graphqlWs, { subprotocol: 'graphql-transport-ws', operationIds: ['3'] })
    const res = decodeProtocolResponse(req, resOf(ex))
    // The generic WS path (no GraphQL-WS facts) ignores operation ids and decodes this direction `ok`.
    assert.deepEqual([res.outcome, res.hasSubstantiveData], ['error', true])
  })
})

describe('GraphQL-WS request decode: strict subprotocol grammar', () => {
  test('subscriptions-transport-ws `start` decodes with its subprotocol', () => {
    const d = decodeProtocolRequest(wsReq(opFrame('start', 'q7')))
    assert.deepEqual(d.graphqlWs, {
      subprotocol: 'subscriptions-transport-ws',
      operationIds: ['q7'],
    })
    assert.equal(d.opId, 'msg:start|gql:subscription:recordChanged')
    assert.equal(d.isReadOperation, false)
  })

  test('the operation key is the WS codec key whether or not GraphQL-WS facts attach', () => {
    const declared = decodeProtocolRequest(
      wsReq(opFrame('subscribe'), { 'sec-websocket-protocol': 'graphql-transport-ws' }),
    )
    const contradicted = decodeProtocolRequest(
      wsReq(opFrame('subscribe'), { 'sec-websocket-protocol': 'graphql-ws' }),
    )
    assert.ok(declared.graphqlWs)
    assert.equal(contradicted.graphqlWs, undefined)
    assert.equal(declared.operationKey, contradicted.operationKey)
  })

  for (const [name, body] of [
    ['mixed subprotocols', { frames: [opFrame('subscribe'), opFrame('start', '2')] }],
    ['foreign client frame', { frames: [opFrame('subscribe'), { type: 'join', room: 'r1' }] }],
    [
      'server-only frame type from the client',
      { frames: [opFrame('subscribe'), { type: 'next' }] },
    ],
    ['decoy subscribe without a GraphQL payload', { id: '9', type: 'subscribe' }],
    ['subscribe without an id', { type: 'subscribe', payload: { query: QUERY } }],
    ['no operation opened', { type: 'connection_init', payload: {} }],
  ] as const) {
    test(`${name} is never a GraphQL-WS conversation`, () => {
      assert.equal(decodeProtocolRequest(wsReq(body)).graphqlWs, undefined)
    })
  }
})

describe('GraphQL-WS response decode: fail-closed subprotocol grammar', () => {
  const gtw = wsReq(opFrame('subscribe'))
  const stw = wsReq(opFrame('start'))

  for (const [name, req, frames] of [
    ['connection_ack', gtw, [{ type: 'connection_ack' }]],
    ['ping', gtw, [{ type: 'ping' }]],
    ['own complete', gtw, [{ id: '1', type: 'complete' }]],
    ['legacy keep-alive', stw, [{ type: 'ka' }]],
    ['ack then complete', gtw, [{ type: 'connection_ack' }, { id: '1', type: 'complete' }]],
  ] as const) {
    test(`${name} is protocol chatter, never operation data`, () => {
      const d = decode(req, reply(frames))
      assert.deepEqual([d.outcome, d.hasSubstantiveData], ['ok', false])
    })
  }

  test('typed errors[] in a `next` / legacy `data` result is denied', () => {
    for (const [req, type] of [
      [gtw, 'next'],
      [stw, 'data'],
    ] as const) {
      const d = decode(
        req,
        reply([{ id: '1', type, payload: { data: null, errors: [TYPED_FORBIDDEN] } }]),
      )
      assert.deepEqual([d.outcome, d.denialReason], ['denied', 'FORBIDDEN'], type)
    }
  })

  test('`error` and `connection_error` frames decode as GraphQL error lists, never ok', () => {
    const typed = decode(gtw, reply([{ id: '1', type: 'error', payload: [TYPED_FORBIDDEN] }]))
    assert.deepEqual([typed.outcome, typed.denialReason], ['denied', 'FORBIDDEN'])
    const legacy = decode(stw, reply([{ id: '1', type: 'error', payload: TYPED_FORBIDDEN }]))
    assert.equal(legacy.outcome, 'denied')
    const conn = decode(
      stw,
      reply([{ type: 'connection_error', payload: { extensions: { code: 'UNAUTHENTICATED' } } }]),
    )
    assert.deepEqual([conn.outcome, conn.denialReason], ['denied', 'UNAUTHENTICATED'])
    const untyped = decode(gtw, reply([{ id: '1', type: 'error', payload: [{ message: '' }] }]))
    assert.equal(untyped.outcome, 'error')
    const empty = decode(gtw, reply([{ id: '1', type: 'error', payload: [] }]))
    assert.equal(empty.outcome, 'error')
  })

  test('a result without data or errors is an error, never ok', () => {
    const d = decode(gtw, reply([{ id: '1', type: 'next', payload: { data: null } }]))
    assert.deepEqual([d.outcome, d.hasSubstantiveData], ['error', false])
  })

  test('a result for an unopened operation id is never ok and keeps its data visible', () => {
    const foreign = { id: '2', type: 'next', payload: { data: { recordChanged: { id: 'r9' } } } }
    const d = decode(gtw, reply([{ type: 'connection_ack' }, foreign]))
    assert.deepEqual([d.outcome, d.hasSubstantiveData], ['error', true])
    const mixed = decode(
      gtw,
      reply([foreign, { id: '1', type: 'error', payload: [TYPED_FORBIDDEN] }]),
    )
    assert.deepEqual([mixed.outcome, mixed.hasSubstantiveData], ['denied', true])
  })

  test('the other subprotocol result type and unknown frames are errors', () => {
    const crossed = decode(stw, reply([{ id: '1', type: 'next', payload: { data: { a: 1 } } }]))
    assert.equal(crossed.outcome, 'error')
    const unknown = decode(gtw, reply([{ id: '1', type: 'payload', data: { a: 1 } }]))
    assert.equal(unknown.outcome, 'error')
  })

  test('newline-joined recorded reply frames decode frame by frame', () => {
    const body = [
      { type: 'connection_ack' },
      { id: '1', type: 'next', payload: { errors: [TYPED_FORBIDDEN] } },
    ]
      .map(f => JSON.stringify(f))
      .join('\n')
    const d = decode(gtw, { status: 101, body })
    assert.deepEqual([d.outcome, d.denialReason], ['denied', 'FORBIDDEN'])
  })

  test('a refused handshake keeps the HTTP classification', () => {
    const d = decode(gtw, { status: 403, body: '' })
    assert.deepEqual([d.outcome, d.denialReason], ['denied', 'http_403'])
    const notUpgraded = decode(gtw, {
      status: 200,
      body: JSON.stringify({
        id: '1',
        type: 'next',
        payload: { data: { recordChanged: { id: 'r1' } } },
      }),
    })
    assert.equal(notUpgraded.outcome, 'error')
  })

  test('clean twin: a data result on the opened id is substantive ok', () => {
    const d = decode(
      gtw,
      reply([
        { type: 'connection_ack' },
        { id: '1', type: 'next', payload: { data: { recordChanged: { id: 'r1', body: 'b' } } } },
        { id: '1', type: 'complete' },
      ]),
    )
    assert.deepEqual([d.outcome, d.hasSubstantiveData], ['ok', true])
  })
})
