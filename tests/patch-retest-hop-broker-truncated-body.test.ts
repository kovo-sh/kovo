/**
 * Composite patch-retest producer hop replay vs a broker-truncated response body (`bodyTruncated: true`).
 *
 * A body the broker cut short is not the whole response, so a producer capability missing from it is unproven, never
 * "no longer emitted" -> `fixed`. The hop replay must fail closed (`inconclusive`) whenever the broker reports a cut.
 *
 *  (a) 1 MiB JSON body cut by the response-body ceiling: the cut text is unparseable and becomes one oversized `$body`
 *      walk token, so the slot-walk `max_value_chars` ceiling already fails closed (SLOT_WALK_TRUNCATED).
 *  (b) Bounded SSE capture cut (`idle_window`, zero events delivered -> empty body, `bodyTruncated: true`): no walk
 *      ceiling trips, so the stored `$body` slot reads as withheld and the producer edge as sanitized.
 *  Clean twin: the same empty stream ended by the server (`eof`, `bodyTruncated: false`) is a proven non-emission.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { sha256Hex } from '../src/server/composite-receipt.ts'
import type {
  CausalEdgeBinding,
  HopReceipt,
  HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
// Binds the patch-workflow host port (sha256Hex / hasVaultScrubbedToken / drift) before the split stages run.
import '../src/server/remediation/patch-workflow.ts'
import {
  executeHopTargets,
  type HopReplayScope,
} from '../src/server/remediation/patch-workflow-hop-targets.ts'
import type { OriginalValueSlot } from '../src/server/remediation/patch-workflow-types.ts'

const CAP = 'cap:hop_1:export_token'
const EDGE_KEY = 'hop-1->hop-2:value_binding'

function hop(): HopReceipt {
  return {
    hopId: 'hop-1',
    surface: 'http',
    target: { origin: 'http://127.0.0.1:9', method: 'GET', pathAndQuery: '/exports' },
    exchangeIds: [],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'lists export rows carrying an export token',
    producedCapabilities: [CAP],
    consumedCapabilities: [],
  } as HopReceipt
}

function edge(original: string): CausalEdgeBinding {
  return {
    kind: 'value_binding',
    fromHopId: 'hop-1',
    toHopId: 'hop-2',
    capabilityHandle: CAP,
    valueDigest: sha256Hex(original),
  }
}

function slot(
  original: string,
  slotSource: OriginalValueSlot['slotSource'],
  slotPath: string,
): Map<string, OriginalValueSlot> {
  return new Map([
    [
      EDGE_KEY,
      {
        edgeKey: EDGE_KEY,
        capabilityHandle: CAP,
        originalValue: original,
        originalDigest: sha256Hex(original),
        slotSource,
        slotPath,
        appearsInConsumer: true,
      },
    ],
  ])
}

async function replayProducer(
  res: { body: string; bodyTruncated: boolean; contentType: string },
  original: string,
  slots: Map<string, OriginalValueSlot>,
) {
  const exchange = {
    exchangeId: 'ex-1',
    status: 200,
    body: res.body,
    bodyTruncated: res.bodyTruncated,
    respHeaders: { 'content-type': res.contentType },
    pathAndQuery: '/exports',
  } as unknown as BrokerExchangeResult
  const scope = {
    s: {
      ctx: {
        broker: {
          executeHttp: async (req: {
            onRawResponse?: (r: { body: string; headers: Record<string, string> }) => void
          }) => {
            // The broker hands the raw tap the same cut text it archived.
            req.onRawResponse?.({ body: res.body, headers: { 'content-type': res.contentType } })
            return exchange
          },
        },
        grant: {},
      },
      origSlotsByEdge: slots,
      liveRebindingsByEdge: new Map(),
      origDerivedTokensByEdge: new Map(),
      cryptoMaterialChangedEdges: new Set(),
      recordReplayedExchange: () => 'replayed-1',
      buildSignedEntry: () => ({}) as HostTranscriptEntry,
      nextTs: () => 1,
    },
    hopCtx: {
      hop: hop(),
      hopIndex: 0,
      incomingEdges: [],
      outgoingEdges: [edge(original)],
      availableCapabilities: [],
      signal: AbortSignal.timeout(5_000),
    },
    override: undefined,
    isTerminalHop: false,
    edgeCorrIds: [],
    acc: { entries: [], replayedExchangeIds: [], reboundValueDigests: {} },
  } as unknown as HopReplayScope
  return executeHopTargets(scope, [
    {
      req: {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: 'http://127.0.0.1:9',
        method: 'GET',
        pathAndQuery: '/exports',
      },
      originalStatus: 200,
      arm: 'probe',
      persona: null,
      bodyUnsealed: false,
      injectedDigests: [],
    },
  ])
}

test('(a) 1 MiB JSON export list cut by the broker body ceiling -> inconclusive, never "not emitted"', async () => {
  const original = 'exp-tok-0123456789abcdef'
  const rows = Array.from({ length: 20_000 }, (_, i) => ({
    id: i,
    label: `row-${i}-${'x'.repeat(40)}`,
  }))
  const full = JSON.stringify({ rows, export: { token: original } })
  // The cut drops the trailing `export.token` slot: the value is missing only because of the cut.
  const cut = full.slice(0, 1024 * 1024)
  assert.ok(!cut.includes(original))
  const run = await replayProducer(
    { body: cut, bodyTruncated: true, contentType: 'application/json' },
    original,
    slot(original, 'json', 'export.token'),
  )
  assert.equal(run.failure?.outcome, 'inconclusive')
  // Incidental guard on HEAD: the unparseable cut becomes one `$body` token over the walk's max_value_chars ceiling.
  assert.equal(run.failure?.errorCode, 'SLOT_WALK_TRUNCATED')
  assert.equal(run.hopEmittedAll.has(CAP), false)
})

test('(b) SSE producer cut by the capture idle window (empty, bodyTruncated) -> inconclusive, never "not emitted"', async () => {
  const original = 'event: export\ndata: {"token":"exp-tok-0123456789abcdef"}'
  const run = await replayProducer(
    { body: '', bodyTruncated: true, contentType: 'text/event-stream' },
    original,
    slot(original, 'body', '$body'),
  )
  // HEAD: failure is null and the edge reads as sanitized, so the chain break certifies the patch `fixed`.
  assert.equal(
    run.failure?.outcome,
    'inconclusive',
    'a broker-truncated producer body must never prove the capability is no longer emitted',
  )
  assert.equal(run.hopEmittedAll.has(CAP), false)
})

test('(c) JSON over an operator-lowered broker body limit (cut under every walk ceiling) -> inconclusive', async () => {
  const original = 'exp-tok-0123456789abcdef'
  const rows = Array.from({ length: 40 }, (_, i) => ({ id: i, label: `row-${i}` }))
  const full = JSON.stringify({ rows, export: { token: original } })
  // A 1 KiB broker limit: the cut text is one `$body` token under max_value_chars, so no walk ceiling trips.
  const cut = full.slice(0, 1024)
  assert.ok(!cut.includes(original) && full.length > cut.length)
  const run = await replayProducer(
    { body: cut, bodyTruncated: true, contentType: 'application/json' },
    original,
    slot(original, 'json', 'export.token'),
  )
  assert.equal(run.failure?.outcome, 'inconclusive')
  assert.equal(run.failure?.errorCode, 'RESPONSE_BODY_TRUNCATED')
  assert.equal(run.hopEmittedAll.has(CAP), false)
})

test('clean twin: the whole (uncut) JSON showing the producer value is a proven emission', async () => {
  const original = 'exp-tok-0123456789abcdef'
  const full = JSON.stringify({
    export: { token: original },
    rows: Array.from({ length: 40 }, (_, i) => i),
  })
  const run = await replayProducer(
    { body: full, bodyTruncated: false, contentType: 'application/json' },
    original,
    slot(original, 'json', 'export.token'),
  )
  assert.equal(run.failure, null)
  assert.equal(run.hopEmittedAll.has(CAP), true)
})

test('clean twin: the same empty SSE stream ended by the server (eof) is a proven non-emission', async () => {
  const original = 'event: export\ndata: {"token":"exp-tok-0123456789abcdef"}'
  const run = await replayProducer(
    { body: '', bodyTruncated: false, contentType: 'text/event-stream' },
    original,
    slot(original, 'body', '$body'),
  )
  assert.equal(run.failure, null)
  assert.equal(run.hopEmittedAll.has(CAP), false)
})
