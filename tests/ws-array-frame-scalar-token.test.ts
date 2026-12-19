/**
 * WS positional tuple frames: only an identifier-shaped scalar is read as a failure token, and a positional scalar
 * fails the tuple `error` at most: it never mints a `denied` refusal. A free-text scalar (a broadcast chat line whose
 * words spell a denial code) is data, so it never fails the tuple and never drops an anonymous room's public veto.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://app.test'
const TARGET = 'item_wsa1'
const JOIN = '[null,"1","room:items","join",{}]'
const wsRes = (body: string) =>
  decodeProtocolResponse(
    decodeProtocolRequest({
      origin: ORIGIN,
      method: 'WS',
      path: '/ws/live',
      headers: {},
      body: JOIN,
    }),
    { status: 101, headers: {}, body },
  )
const PROSE = [
  'you are not authorized to post here',
  'Access denied for guests',
  'session expired, rejoin',
]
const dataTuple = `[null,null,"room:items","update",{"id":"${TARGET}","name":"original"}]`
const chatTuple = (line: string): string =>
  JSON.stringify([null, null, 'room:items', 'chat', line, { id: TARGET, name: 'original' }])

describe('WS tuple scalars: free-text prose is data, never a failure token', () => {
  test('a tuple whose free-text scalar spells a denial code stays ok and substantive', () => {
    for (const line of PROSE) {
      const d = wsRes(chatTuple(line))
      assert.equal(d.outcome, 'ok', line)
      assert.equal(d.hasSubstantiveData, true, line)
    }
  })

  test('a multi-frame reply carrying a prose chat tuple is never denied as a whole', () => {
    const body = JSON.stringify({
      frames: [JSON.parse(chatTuple(PROSE[0]!)), JSON.parse(dataTuple)],
    })
    const d = wsRes(body)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })

  test('an identifier-shaped denial token fails the tuple closed as error, never denied', () => {
    for (const tok of ['unauthorized', 'error:unauthorized', 'SESSION_EXPIRED']) {
      const d = wsRes(JSON.stringify([null, '1', 'room:items', tok, { id: TARGET }]))
      assert.equal(d.outcome, 'error', tok)
      assert.equal(d.denialReason, undefined, tok)
      assert.equal(d.hasSubstantiveData, false, tok)
    }
  })

  test('a container denial envelope still reads denied (structured evidence, not a scalar)', () => {
    const d = wsRes('[null,"1","room:items","reply",{"status":"error","message":"forbidden"}]')
    assert.equal(d.outcome, 'denied')
    assert.equal(d.hasSubstantiveData, false)
  })
})

const raw = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: `/api/items/${TARGET}`,
  actorPersona: null,
  status: 200,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: TARGET, name: 'original' }),
  ...over,
})
const probe = raw('prb', 1, {
  method: 'PATCH',
  actorPersona: 'member_b',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer member-b' },
  requestBody: '{"name":"changed"}',
})
const anonRoom = (responseBody: string): RawFactExchangeInput =>
  raw('anon_ws', 2, {
    method: 'WS',
    pathAndQuery: '/ws/live',
    requestBody: JOIN,
    status: 101,
    responseHeaders: { upgrade: 'websocket', connection: 'Upgrade' },
    responseBody,
  })
const vetoesTarget = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: TARGET,
  }).ok

describe('fact graph: a prose chat line never erodes an anonymous tuple room veto', () => {
  test('an anonymous room serving the target beside a denial-worded chat line still vetoes', () => {
    for (const line of PROSE)
      assert.equal(vetoesTarget([probe, anonRoom(chatTuple(line))]), true, line)
  })

  test('the same room as a multi-frame reply still vetoes', () => {
    const body = JSON.stringify({
      frames: [JSON.parse(chatTuple(PROSE[1]!)), JSON.parse(dataTuple)],
    })
    assert.equal(vetoesTarget([probe, anonRoom(body)]), true)
  })
})
