/**
 * Broker body truncation union guard (QA c809c31ec structural ask): a broker-cut response body is a PREFIX and must
 * never be read as a complete / sanitized response.
 *
 *  (1) Type level: `CapturedResponseBody` is complete-or-truncated; a `truncated` capture cannot pose as `complete`
 *      and `text` is unreachable without narrowing (`@ts-expect-error`, enforced by `tsc --noEmit`).
 *  (2) `replayHopTarget` (`executeHopTargets`): a broker-cut probe response (redacted plane OR raw host capture) fails
 *      closed `inconclusive`. Its clean complete twin reads the same omission as proven.
 *  (3) The static consumer scan (a broker-result `.body` read must sit in a function that narrows it) is
 *      `scripts/static-invariants/broker-body-truncation-union-guard.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
} from '../src/server/boundary/transport/broker.ts'
import {
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../src/server/boundary/transport/broker-captured-body.ts'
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
import { PATCH_RETEST_SLOT_WALK_BUDGETS } from '../src/server/run-safety-budgets.ts'

test('(1) a truncated capture never compiles as complete; text needs narrowing', () => {
  const cut: CapturedResponseBody = readCompleteBrokerBody({ body: '{"da', bodyTruncated: true })
  const whole: CapturedResponseBody = readCompleteBrokerBody({ body: '{}', bodyTruncated: false })
  assert.deepEqual(cut, { kind: 'truncated', prefix: '{"da' })
  assert.deepEqual(whole, { kind: 'complete', text: '{}' })
  const truncated = { kind: 'truncated', prefix: 'x' } as const
  // @ts-expect-error a truncated prefix is not a complete body
  const posing: { readonly kind: 'complete'; readonly text: string } = truncated
  assert.equal(posing.kind, 'truncated')
  // @ts-expect-error `text` exists only on the narrowed `complete` variant
  assert.equal(cut.text, undefined)
  // A transport `RawHttpResponse` may omit its body: a cut empty capture stays a (empty) truncated prefix.
  assert.deepEqual(readCompleteBrokerBody({ bodyTruncated: true }), {
    kind: 'truncated',
    prefix: '',
  })
  if (whole.kind === 'complete') assert.equal(whole.text, '{}')
})

const CAP = 'cap:hop_1:token'
const ORIGINAL = 'tok-original-123456'
const EDGE: CausalEdgeBinding = {
  kind: 'value_binding',
  fromHopId: 'hop-1',
  toHopId: 'hop-2',
  capabilityHandle: CAP,
  valueDigest: sha256Hex(ORIGINAL),
}
const EDGE_KEY = 'hop-1->hop-2:value_binding'
const HOP = {
  hopId: 'hop-1',
  surface: 'http',
  target: { origin: 'http://127.0.0.1:9', method: 'POST', pathAndQuery: '/session' },
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'mints a session token',
  producedCapabilities: [CAP],
  consumedCapabilities: [],
} as HopReceipt
const ORIG_SLOT: OriginalValueSlot = {
  edgeKey: EDGE_KEY,
  capabilityHandle: CAP,
  originalValue: ORIGINAL,
  originalDigest: sha256Hex(ORIGINAL),
  slotSource: 'json',
  slotPath: 'data.token',
  appearsInConsumer: true,
}

/** One probe-arm hop replay whose broker answers with the given redacted/raw cut flags. */
async function replayProbe(
  cut: { redacted: boolean; raw: boolean | null },
  body = JSON.stringify({ data: { other: 1 } }),
) {
  const exchange = {
    exchangeId: 'ex-1',
    status: 200,
    body,
    bodyBytes: Buffer.byteLength(body),
    bodyTruncated: cut.redacted,
    respHeaders: { 'content-type': 'application/json' },
    pathAndQuery: '/session',
  } as unknown as BrokerExchangeResult
  const executeHttp = async (req: BrokerHttpRequest): Promise<BrokerExchangeResult> => {
    if (cut.raw !== null) {
      req.onRawResponse?.({
        body,
        bodyTruncated: cut.raw,
        headers: { 'content-type': 'application/json' },
        redactionSecrets: [],
      })
    }
    return exchange
  }
  const entries: HostTranscriptEntry[] = []
  const scope = {
    s: {
      ctx: { broker: { executeHttp }, grant: {} },
      origSlotsByEdge: new Map([[EDGE_KEY, ORIG_SLOT]]),
      liveRebindingsByEdge: new Map(),
      origDerivedTokensByEdge: new Map(),
      cryptoMaterialChangedEdges: new Set(),
      recordReplayedExchange: () => 'replayed-1',
      buildSignedEntry: () => ({}) as HostTranscriptEntry,
      nextTs: () => 1,
    },
    hopCtx: {
      hop: HOP,
      hopIndex: 0,
      incomingEdges: [],
      outgoingEdges: [EDGE],
      availableCapabilities: [],
      signal: AbortSignal.timeout(5_000),
    },
    override: undefined,
    isTerminalHop: false,
    edgeCorrIds: [],
    acc: { entries, replayedExchangeIds: [], reboundValueDigests: {} },
  } as unknown as HopReplayScope
  const run = await executeHopTargets(scope, [
    {
      req: {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: 'http://127.0.0.1:9',
        method: 'POST',
        pathAndQuery: '/session',
      },
      originalStatus: 200,
      arm: 'probe',
      persona: null,
      bodyUnsealed: false,
      injectedDigests: [],
    },
  ])
  return { run, entries }
}

for (const cut of [
  { redacted: true, raw: true },
  { redacted: true, raw: null },
  { redacted: false, raw: true },
]) {
  test(`(2) broker-cut hop response never reads as complete (${JSON.stringify(cut)})`, async () => {
    const { run, entries } = await replayProbe(cut)
    assert.equal(run.failure?.outcome, 'inconclusive')
    assert.equal(run.failure?.errorCode, 'RESPONSE_BODY_TRUNCATED')
    assert.equal(run.hopEmittedAll.size, 0)
    assert.equal(entries.length, 1, 'the cut exchange is still host-signed as failure evidence')
  })
}

test('(2) an oversized broker-cut prefix retains the slot-budget diagnostic', async () => {
  const { maxValueChars } = PATCH_RETEST_SLOT_WALK_BUDGETS
  const { run, entries } = await replayProbe(
    { redacted: false, raw: true },
    'x'.repeat(maxValueChars + 1),
  )
  assert.equal(run.failure?.outcome, 'inconclusive')
  assert.equal(run.failure?.errorCode, 'SLOT_WALK_TRUNCATED')
  assert.equal(run.hopEmittedAll.size, 0)
  assert.equal(entries.length, 1)
})

test('(2) clean complete twin: the same omission is a proven non-emission', async () => {
  for (const raw of [false, null]) {
    const { run } = await replayProbe({ redacted: false, raw })
    assert.equal(run.failure, null)
    assert.equal(run.hopEmittedAll.has(CAP), false)
  }
})
