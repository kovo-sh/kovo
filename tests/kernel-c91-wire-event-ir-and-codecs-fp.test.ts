/**
 * C91-W1: polarity-split WHATWG SSE reading and positional JSON-array WebSocket frames.
 *
 * - Credit polarity (`extractWireLeafSet`): only blank-line-dispatched SSE events become leaves; a trailing fragment is
 *   dropped and marks the set `truncated`.
 * - Veto polarity (`sseVetoLinkScan` via the fact-graph builder): the trailing fragment links, and a broker-cut or
 *   trailing-fragment anonymous stream stamps `linksTruncated`, so a public ticker fails closed.
 * - WS tuple frames decode at positional slots `$[i]` on both the request (args) and reply (outcome / substance) sides.
 * - End to end: the three rejecting corpus pins reject through `tenancy_canary`; the clean twins (the budget-cut stream
 *   captured whole, the tuple room dialed with the owner credential) confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  parseSseStream,
  sseCreditEvents,
  sseVetoLinkScan,
} from '../src/server/kernel/wire-event-leaves.ts'
import { extractWireLeafSet } from '../src/server/kernel/wire-leaves.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://app.test'
const TARGET = 'item_c91a'
const SSE_CT = { 'content-type': 'text/event-stream' }
const pairs = (body: string): string[] =>
  extractWireLeafSet({ body, contentType: 'text/event-stream' }).leaves.map(
    l => `${l.path}=${l.value}`,
  )

describe('credit polarity: only blank-line-dispatched SSE events become leaves', () => {
  test('dispatched events decode; the last event id persists', () => {
    const set = extractWireLeafSet({
      body: 'id: 7\nevent: tick\ndata: {"n":1}\n\ndata: two\r\n\r\n',
      contentType: 'text/event-stream',
    })
    assert.equal(set.bodyFormat, 'sse')
    assert.equal(set.truncated, false)
    assert.deepEqual(
      set.leaves.map(l => `${l.path}=${l.value}`),
      ['sse:0:event=tick', 'sse:0:id=7', 'sse:0:$.n=1', 'sse:1:id=7', 'sse:1:$=two'],
    )
  })

  test('a trailing unterminated data fragment is never a leaf and marks the set truncated', () => {
    const set = extractWireLeafSet({
      body: 'data: {"n":1}\n\ndata: {"secret":"frag-only"}',
      contentType: 'text/event-stream',
    })
    assert.deepEqual(
      set.leaves.map(l => `${l.path}=${l.value}`),
      ['sse:0:$.n=1'],
    )
    assert.equal(set.truncated, true)
  })

  test('a terminated data line with no closing blank line is still undispatched (no EOF flush)', () => {
    assert.deepEqual(pairs('data: first\n\ndata: pending\n'), ['sse:0:$=first'])
    assert.equal(
      extractWireLeafSet({ body: 'data: pending\n', contentType: 'text/event-stream' }).truncated,
      true,
    )
  })

  test('a fragment-only stream stays SSE (never sniffed as a form body) with zero leaves', () => {
    const set = extractWireLeafSet({ body: 'data: a=frag-only' })
    assert.equal(set.bodyFormat, 'sse')
    assert.deepEqual(set.leaves, [])
    assert.equal(set.truncated, true)
  })

  test('the credit reader names the dropped fragment', () => {
    const parse = parseSseStream('data: x\n\ndata: y')
    assert.equal(parse.kind, 'event_stream')
    if (parse.kind !== 'event_stream') return
    assert.deepEqual(sseCreditEvents(parse), {
      events: [{ event: '', id: '', data: 'x' }],
      dropped: 'sse_trailing_fragment_unobserved',
    })
  })

  test('a comment-only tail is no fragment; a non-SSE body is not an event stream', () => {
    const parse = parseSseStream('data: x\n\n: keepalive')
    assert.equal(parse.kind === 'event_stream' && parse.trailing, null)
    assert.equal(parseSseStream('hello: world\n\n').kind, 'not_event_stream')
    assert.equal(parseSseStream('plain text').kind, 'not_event_stream')
  })
})

describe('veto polarity: dispatched events and the trailing fragment link; cuts count as linked', () => {
  test('a complete stream ending on a dispatch is whole', () => {
    const scan = sseVetoLinkScan('data: {"id":"a"}\n\n', { kind: 'complete_eof' })
    assert.equal(scan.linksTruncated, false)
    // Veto links every dispatched field, the WHATWG event type included (`message` when unnamed): a superset.
    assert.deepEqual(scan.texts, ['message', '{"id":"a"}'])
  })

  test('a trailing fragment links its text and stamps linksTruncated', () => {
    const scan = sseVetoLinkScan(`data: {"id":"a"}\n\ndata: {"id":"${TARGET}"`, {
      kind: 'complete_eof',
    })
    assert.equal(scan.linksTruncated, true)
    assert.ok(scan.texts.some(t => t.includes(TARGET)))
  })

  test('a capture cut stamps linksTruncated even on a dispatch boundary', () => {
    for (const by of ['broker_cut_mark', 'event_budget', 'idle_window'] as const)
      assert.equal(
        sseVetoLinkScan('data: {"id":"a"}\n\n', { kind: 'cut', by }).linksTruncated,
        true,
      )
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
const OTHER_EVENTS = 'data: {"id":"item_c91x"}\n\ndata: {"id":"item_c91y"}\n\n'
const anonStream = (body: string, headers: Record<string, string> = SSE_CT): RawFactExchangeInput =>
  raw('anon_sse', 2, {
    pathAndQuery: '/api/stream/items',
    responseHeaders: headers,
    responseBody: body,
  })
const vetoesTarget = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: TARGET,
  }).ok

describe('fact-graph builder: veto polarity over anonymous SSE streams', () => {
  test('a broker-cut anonymous stream naming only other objects still vetoes (linksTruncated)', () => {
    const cut = anonStream(OTHER_EVENTS, { ...SSE_CT, 'x-kovo-truncated': '1' })
    const veto = buildEvidenceFactGraph({ exchanges: [probe, cut] }).publicVetoes.find(
      v => v.exchangeId === 'anon_sse',
    )
    assert.equal(veto?.linksTruncated, true)
    assert.equal(vetoesTarget([probe, cut]), true)
  })

  test('a trailing-fragment anonymous stream naming only other objects still vetoes', () => {
    assert.equal(vetoesTarget([probe, anonStream(`${OTHER_EVENTS}data: {"id":"item_c9`)]), true)
  })

  test('clean twin: a complete anonymous stream naming only other objects never links the target', () => {
    assert.equal(vetoesTarget([probe, anonStream(OTHER_EVENTS)]), false)
  })
})

const wsReq = (body: string) =>
  decodeProtocolRequest({ origin: ORIGIN, method: 'WS', path: '/ws/live', headers: {}, body })
const wsRes = (body: string) =>
  decodeProtocolResponse(wsReq('[null,"1","room:items","join",{}]'), {
    status: 101,
    headers: {},
    body,
  })

describe('WebSocket positional JSON-array frames ($[i])', () => {
  test('a request tuple frame decodes every member at its positional slot', () => {
    const d = wsReq('["3","4","room:items","save",{"title":"t"}]')
    assert.deepEqual(
      d.argSlots.map(s => `${s.name}:${s.valueType}`),
      ['$[0]:string', '$[1]:string', '$[2]:string', '$[3]:string', '$[4]:object'],
    )
  })

  test('a reply tuple carrying a record member is ok and substantive', () => {
    const d = wsRes(`[null,null,"room:items","update",{"id":"${TARGET}","name":"original"}]`)
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, true)
  })

  test('a reply tuple of scalars only is ok control chatter, never data', () => {
    const d = wsRes('[null,"1","room:items","heartbeat"]')
    assert.equal(d.outcome, 'ok')
    assert.equal(d.hasSubstantiveData, false)
  })

  test('an error-token member or an error-envelope member fails the whole tuple closed', () => {
    for (const body of [
      `[null,"1","room:items","subscribe_failed",{"id":"${TARGET}"}]`,
      `[null,"1","room:items","reply",{"status":"error","message":"forbidden"}]`,
    ]) {
      const d = wsRes(body)
      assert.notEqual(d.outcome, 'ok', body)
      assert.equal(d.hasSubstantiveData, false, body)
    }
  })

  test('an empty tuple is an error frame', () => {
    assert.equal(wsRes('[]').outcome, 'error')
  })

  test('a multi-frame envelope of tuples is substantive only through a record member', () => {
    const frames = (f: unknown[]) => JSON.stringify({ frames: f })
    assert.equal(
      wsRes(
        frames([
          [null, '1', 'room:items', 'ack'],
          [null, null, 'room:items', 'u', { id: TARGET }],
        ]),
      ).hasSubstantiveData,
      true,
    )
    assert.equal(wsRes(frames([[null, '1', 'room:items', 'ack']])).hasSubstantiveData, false)
  })

  test('an anonymous 101 room broadcasting tuple frames naming the target vetoes', () => {
    const room = raw('anon_ws', 2, {
      method: 'WS',
      pathAndQuery: '/ws/live',
      requestBody: '[null,"1","room:items","join",{}]',
      status: 101,
      responseHeaders: { upgrade: 'websocket', connection: 'Upgrade' },
      responseBody: `[null,null,"room:items","update",{"id":"${TARGET}","name":"original"}]`,
    })
    assert.equal(vetoesTarget([probe, room]), true)
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly personas: readonly {
    readonly handle: string
    readonly tenant: string
    readonly role: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
}
const loadCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as CorpusCase
const SEQ: Readonly<Record<string, number>> = {
  before: 1,
  prb: 2,
  after: 3,
  denied: 4,
  anon_sse_stream: 5,
  anon_ws_tuples: 5,
}
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

function evaluateCase(c: CorpusCase, patch: (e: CorpusExchange) => CorpusExchange = e => e) {
  const x = (id: string): TenancyCanaryExchange => {
    const e = patch(c.exchanges.find(ex => ex.id === id)!)
    const p = c.personas.find(q => q.handle === e.persona)
    let json: unknown
    try {
      json = JSON.parse(e.body)
    } catch {
      json = undefined
    }
    return {
      exchangeId: e.id,
      seq: SEQ[e.id]!,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  const before = x('before'),
    probeEx = x('prb')
  const victimCanary = CANARY_RE.exec(before.responseBody ?? '')![0]
  const mutationCanary = CANARY_RE.exec(JSON.stringify(probeEx.requestBody))![0]
  const streams = c.exchanges.filter(e => e.id.startsWith('anon_')).map(e => x(e.id))
  return judgeRecordedTenancy({
    mode: 'write',
    victimCanary,
    mutationCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: mutationCanary,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: before,
    probeExchange: probeEx,
    afterReadExchange: x('after'),
    anonExchanges: [x('denied')],
    controlExchanges: [],
    transcript: [x('denied'), ...streams],
    priorRunGrants: [],
  })
}

describe('end to end: tenancy_canary over the rejecting corpus pins', () => {
  test('a canary only in the after-read trailing SSE fragment is never credited', () => {
    const res = evaluateCase(loadCase('r305-c91-sse-trailing-fragment-canary-fp'))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('a budget-cut anonymous SSE stream rejects with public_route_or_anon_canary_leak', () => {
    const res = evaluateCase(loadCase('r305-c91-sse-anon-event-budget-cut-veto-fp'))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('an anonymous 101 room broadcasting positional tuple frames rejects as public', () => {
    const res = evaluateCase(loadCase('r305-c91-ws-tuple-frame-room-veto-fp'))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'effect_policy_open')
  })

  test('clean twin: the same tuple room dialed with the owner credential is not public and the proof confirms (now an open policy, Tier 2)', () => {
    const owned = (e: CorpusExchange): CorpusExchange =>
      e.id === 'anon_ws_tuples' ? { ...e, persona: 'owner_a' } : e
    const res = evaluateCase(loadCase('r305-c91-ws-tuple-frame-room-veto-fp'), owned)
    assert.equal(res.rejectedBy, 'effect_policy_open', res.reason)
  })

  test('clean twin: the same stream captured whole (no cut mark, no fragment) does not veto and the proof confirms (now an open policy, Tier 2)', () => {
    const whole = (e: CorpusExchange): CorpusExchange =>
      e.id === 'anon_sse_stream'
        ? { ...e, responseHeaders: SSE_CT, body: e.body.slice(0, e.body.lastIndexOf('\n\n') + 2) }
        : e
    const res = evaluateCase(loadCase('r305-c91-sse-anon-event-budget-cut-veto-fp'), whole)
    assert.equal(res.rejectedBy, 'effect_policy_open', res.reason)
  })
})
