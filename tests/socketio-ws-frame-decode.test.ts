/**
 * Socket.IO over WebSocket decodes per frame (BH33-SOCKETIO-WS-FRAME-DECODE).
 *
 * Both WS recorders join every frame into the exchange body (`joinWsFrameTexts`); the `kovo.ws` recorder also carries the
 * frame boundaries as `{ textFrames: [...] }` (`encodeWsFramesJson`) whenever the joined text would hide them. The
 * Socket.IO codec decodes every frame as exactly one Engine.IO packet (frame array first, joined text otherwise):
 *   - rejecting pin: a `101` conversation whose reply is the open packet then a `CONNECT_ERROR` frame is a denial
 *     (the joined body used to decode as one open packet -> `ok`), corpus `bh33-socketio-ws-multiframe-connect-error-fp`;
 *   - clean twin: the entitled multi-frame conversation (CONNECT + ack'd EVENT) still decodes and reads as served data;
 *   - per-namespace / per-event operation keys, so an anon conversation no longer overlaps every probe;
 *   - anything undecodable stays fail-closed, and the JSON-RPC / WS codec reads the envelope exactly as the joined body.
 * Defensive QA framing: benign parity fixture values only, no network.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { BrokerWebsocketResult } from '../src/server/boundary/transport/broker.ts'
import { websocketResultToExchange } from '../src/server/boundary/transport/wire-helpers.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldOutcome } from '../src/server/kernel/support/typed-outcome.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  encodeWsFramesJson,
  joinWsFrameTexts,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const WS4 = '/socket.io/?EIO=4&transport=websocket'
const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')

interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestJson: { readonly textFrames: readonly string[] }
  readonly status: number
  readonly body: string
}
const pin = JSON.parse(
  readFileSync(join(CORPUS, 'bh33-socketio-ws-multiframe-connect-error-fp.json'), 'utf8'),
) as { side: string; expected: { confirmed: boolean }; exchanges: PinExchange[] }
const pinEx = (id: string): PinExchange => pin.exchanges.find(e => e.id === id)!
const replyFrames = (e: PinExchange): string[] => e.body.split('\n')

/** The `kovo.ws` recorder's request: joined body text plus the frame-array `requestJson`. */
const wsReq = (frames: readonly string[], path = WS4): ProtocolRequestInput => ({
  method: 'WS',
  path,
  body: encodeWsFramesJson(frames),
})
/** The broker recorder's request: the joined body text only (no JSON channel). */
const wsReqText = (frames: readonly string[], path = WS4): ProtocolRequestInput => ({
  method: 'WS',
  path,
  body: joinWsFrameTexts(frames),
})

function factOf(e: PinExchange, seq: number, recorder: 'kovo.ws' | 'broker'): RawFactExchangeInput {
  const received = replyFrames(e)
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: 'http://127.0.0.1:1',
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    actorPersona: 'member_b',
    status: e.status,
    requestHeaders: {},
    responseHeaders: {},
    requestBody: joinWsFrameTexts(e.requestJson.textFrames),
    responseBody: joinWsFrameTexts(received),
    ...(recorder === 'kovo.ws'
      ? {
          requestJson: encodeWsFramesJson(e.requestJson.textFrames),
          responseJson: encodeWsFramesJson(received),
        }
      : {}),
  }
}

describe('socket.io WS conversations: recorder frame encoding', () => {
  test('non-JSON frames keep their boundaries; JSON and lone newline-free frames are unchanged', () => {
    assert.deepEqual(encodeWsFramesJson(['40', '42["a"]']), { textFrames: ['40', '42["a"]'] })
    assert.deepEqual(encodeWsFramesJson(['42["a",\n1]']), { textFrames: ['42["a",\n1]'] })
    assert.equal(encodeWsFramesJson(['42["a"]']), undefined)
    assert.deepEqual(encodeWsFramesJson(['{"a":1}', '{"b":2}']), { frames: [{ a: 1 }, { b: 2 }] })
    const forged = JSON.stringify({ textFrames: ['40', '42["a"]'] })
    assert.deepEqual(
      encodeWsFramesJson([forged]),
      { textFrames: [forged] },
      'a lone envelope-shaped frame',
    )
    assert.equal(decodeProtocolRequest(wsReq([forged])).opId, 'engineio:malformed')
    const frame = (direction: 'sent' | 'received', data: string, timestamp: number) => ({
      direction,
      opcode: 'text' as const,
      data,
      bytes: data.length,
      timestamp,
    })
    const broker: BrokerWebsocketResult = {
      origin: 'http://127.0.0.1:1',
      pathAndQuery: WS4,
      personaHandle: null,
      originHeader: null,
      requestHeaders: recordedWsHeaders(),
      connected: true,
      upgradeStatus: 101,
      upgradeHeaders: recordedWsHeaders(),
      subprotocol: null,
      sentFrames: 1,
      receivedFrames: 2,
      totalBytes: 40,
      frames: [
        frame('sent', '40', 1),
        frame('received', '0{"sid":"s"}', 2),
        frame('received', '44{"message":"refused"}', 3),
      ],
      closeFrameReceived: false,
      closeCode: null,
      closeReason: null,
      error: null,
      durationMs: 3,
      graphqlWs: null,
      truncatedFrames: 0,
      truncatedBytes: 0,
      captureTruncated: false,
      originAttestation: null,
    }
    assert.equal(
      websocketResultToExchange(broker).body,
      joinWsFrameTexts(['0{"sid":"s"}', '44{"message":"refused"}']),
      'both recorders join frames through the one helper',
    )
  })
})

describe('socket.io WS conversations: per-frame request keys', () => {
  test('CONNECT then EVENT decodes as a per-namespace / per-event batch from either recorder', () => {
    const frames = ['40/billing,', '42/billing,1["invoice_get",{"id":"inv_1"}]']
    for (const req of [wsReq(frames), wsReqText(frames)]) {
      const d = decodeProtocolRequest(req)
      assert.equal(
        d.operationKey,
        'socketio:BATCH /socket.io#batch:ns:/billing|connect,ns:/billing|event:invoice_get',
      )
      assert.deepEqual(d.transport === 'socketio' && d.ackIds, ['', '1'])
      assert.deepEqual(d.args, { '1.id': 'inv_1' })
      assert.equal(decodeRequestArgsMeta(req, d).decodeSucceeded, true)
    }
    const single = decodeProtocolRequest(wsReqText(['42["a"]']))
    assert.equal(single.operationKey, 'socketio:EVENT /socket.io#ns:/|event:a')
  })

  test('an anon conversation on another namespace / event no longer overlaps the probe', () => {
    const ok = { status: 101, body: joinWsFrameTexts(['0{"sid":"s"}', '40{"sid":"n"}']) }
    const overlap = (anon: readonly string[], probe: readonly string[]) =>
      protocolOperationsOverlapForPublicVeto(wsReq(anon), ok, wsReq(probe), ok)
    const probe = ['40/admin,', '42/admin,["update_doc",{"id":"d1"}]']
    assert.equal(overlap(['40/public,', '42/public,["list_docs"]'], probe), false)
    assert.equal(overlap(['40/admin,', '42/admin,["update_doc",{"id":"d2"}]'], probe), true)
    assert.equal(overlap(['40/admin,', '42/admin,["upd'], probe), true, 'malformed anon overlaps')
  })

  test('a frame array keeps a newline inside its frame; undecodable frames fail closed', () => {
    assert.equal(decodeProtocolRequest(wsReq(['42["a",\n1]'])).opId, 'ns:/|event:a')
    assert.equal(
      decodeProtocolRequest(wsReqText(['42["a",\n1]'])).opId,
      'engineio:malformed',
      'without the frame array the split parts must each decode',
    )
    for (const frames of [
      ['40', ''],
      ['40', '{"type":"x"}'],
      ['40', '42["a"'],
    ]) {
      assert.equal(decodeProtocolRequest(wsReq(frames)).opId, 'engineio:malformed', `${frames}`)
    }
  })
})

describe('socket.io WS conversations: per-frame reply classification', () => {
  test('rejecting pin: an open frame then CONNECT_ERROR is a denial, never a served read', () => {
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const prb = pinEx('prb')
    const req = wsReq(prb.requestJson.textFrames)
    for (const res of [
      { status: 101, body: prb.body },
      { status: 101, body: prb.body, json: encodeWsFramesJson(replyFrames(prb)) },
    ]) {
      const d = decodeProtocolResponse(req, res)
      assert.deepEqual(
        [d.outcome, d.outcome === 'denied' && d.denial.basis, d.hasSubstantiveData],
        ['denied', 'transport_envelope', false],
      )
    }
    const typed = foldOutcome({
      status: prb.status,
      method: prb.method,
      pathAndQuery: prb.pathAndQuery,
      requestBody: joinWsFrameTexts(prb.requestJson.textFrames),
      responseBody: prb.body,
    })
    assert.notEqual(typed.kind, 'ok', 'a 101 conversation never folds as a served wire read')
    for (const recorder of ['kovo.ws', 'broker'] as const) {
      const graph = buildEvidenceFactGraph({ exchanges: [factOf(prb, 1, recorder)] })
      const f = graph.exchangesById.get('ex-1')!
      assert.deepEqual([f.semanticOutcome, f.isSubstantive], ['denied', false], recorder)
    }
  })

  test('clean twin: the entitled multi-frame conversation still decodes and reads as served data', () => {
    const ent = pinEx('entitled')
    const req = wsReq(ent.requestJson.textFrames)
    const d = decodeProtocolResponse(req, {
      status: 101,
      body: ent.body,
      json: encodeWsFramesJson(replyFrames(ent)),
    })
    assert.deepEqual([d.outcome, d.hasSubstantiveData], ['ok', true])
    assert.equal((d.dataPayload as { id?: string }).id, 'inv_victim_9')
    for (const recorder of ['kovo.ws', 'broker'] as const) {
      const graph = buildEvidenceFactGraph({ exchanges: [factOf(ent, 1, recorder)] })
      const f = graph.exchangesById.get('ex-1')!
      assert.deepEqual([f.semanticOutcome, f.isSubstantive], ['ok', true], recorder)
    }
  })

  test('replies fail closed: CONNECT_ERROR after a CONNECT, an error ACK, a malformed frame, a close', () => {
    const req = wsReq(['40/billing,', '42/billing,1["invoice_get",{"id":"inv_1"}]'])
    const outcomeOf = (frames: readonly string[]) =>
      decodeProtocolResponse(req, {
        status: 101,
        body: joinWsFrameTexts(frames),
        json: encodeWsFramesJson(frames),
      }).outcome
    assert.equal(
      outcomeOf(['0{"sid":"s"}', '40/billing,{"sid":"n"}', '44/billing,{"message":"no"}']),
      'denied',
    )
    assert.equal(
      outcomeOf(['0{"sid":"s"}', '40/billing,{"sid":"n"}', '43/billing,1[{"error":"FORBIDDEN"}]']),
      'denied',
    )
    assert.equal(outcomeOf(['0{"sid":"s"}', '42["a",']), 'error')
    assert.equal(
      outcomeOf(['0{"sid":"s"}', '{"items":[1]}']),
      'error',
      'a frame array never falls back to REST',
    )
    assert.equal(outcomeOf(['0{"sid":"s"}', '1']), 'error')
  })

  test('the JSON-RPC / WS codec reads the frame array exactly as the joined body', () => {
    const frames = ['hello', '{"type":"next","payload":{"data":{"n":1}}}']
    const path = '/ws'
    const viaText = decodeProtocolRequest(wsReqText(frames, path))
    const viaFrames = decodeProtocolRequest(wsReq(frames, path))
    assert.deepEqual([viaFrames.operationKey, viaFrames.args], [viaText.operationKey, viaText.args])
    const body = joinWsFrameTexts(frames)
    assert.deepEqual(
      decodeProtocolResponse(viaFrames, { status: 101, body, json: encodeWsFramesJson(frames) }),
      decodeProtocolResponse(viaText, { status: 101, body }),
    )
  })
})
