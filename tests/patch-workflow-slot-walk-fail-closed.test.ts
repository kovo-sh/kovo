/**
 * Composite patch-retest producer capability inference fails closed (audit P1 "false fixed").
 *
 *  (a) A producer response whose slot walk is clipped by `PATCH_RETEST_SLOT_WALK_BUDGETS` never reads a capability
 *      as "not emitted": the hop replay is `inconclusive` (`SLOT_WALK_TRUNCATED`), never a non-emission -> `fixed`.
 *  (b) Literal `***` / `redacted` values are ordinary fresh values (no English placeholder wordlist).
 *  (c) The host's attested vault-scrub marker (`[redacted]`, `[redacted:<handle>]`) is still a withheld value.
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
  inferEmittedCapabilitiesForHop,
  walkResponseSlotTokens,
} from '../src/server/remediation/patch-workflow-context.ts'
import {
  executeHopTargets,
  type HopReplayScope,
} from '../src/server/remediation/patch-workflow-hop-targets.ts'
import type { OriginalValueSlot } from '../src/server/remediation/patch-workflow-types.ts'
import { PATCH_RETEST_SLOT_WALK_BUDGETS } from '../src/server/run-safety-budgets.ts'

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

function origSlot(slotPath: string): Map<string, OriginalValueSlot> {
  return new Map([
    [
      EDGE_KEY,
      {
        edgeKey: EDGE_KEY,
        capabilityHandle: CAP,
        originalValue: ORIGINAL,
        originalDigest: sha256Hex(ORIGINAL),
        slotSource: 'json',
        slotPath,
        appearsInConsumer: true,
      },
    ],
  ])
}

function nest(depth: number, leaf: unknown): unknown {
  let v = leaf
  for (let i = 0; i < depth; i += 1) v = { [`k${i}`]: v }
  return v
}

function infer(
  json: unknown,
  slots: ReadonlyMap<string, OriginalValueSlot>,
  edge: CausalEdgeBinding = EDGE,
) {
  const body = JSON.stringify(json)
  const res = { status: 200, body: { kind: 'complete' as const, text: body }, json, headers: {} }
  return inferEmittedCapabilitiesForHop(HOP, [edge], res, slots)
}

test('slot walk reports every budget ceiling instead of silently clipping', () => {
  const b = PATCH_RETEST_SLOT_WALK_BUDGETS
  assert.equal(walkResponseSlotTokens('', { a: { b: 'x' } }, {}).truncation, null)
  assert.equal(
    walkResponseSlotTokens('', nest(b.maxDepth + 1, 'deep'), {}).truncation?.ceiling,
    'max_depth',
  )
  const arr = Array.from({ length: b.maxArrayElements + 1 }, (_, i) => `v${i}`)
  assert.equal(walkResponseSlotTokens('', { arr }, {}).truncation?.ceiling, 'max_array_elements')
  const wide = Object.fromEntries(
    Array.from({ length: b.maxTokens + 1 }, (_, i) => [`f${i}`, `v${i}`]),
  )
  const clipped = walkResponseSlotTokens('', wide, {})
  assert.equal(clipped.truncation?.ceiling, 'max_tokens')
  assert.equal(clipped.tokens.length, b.maxTokens)
  const long = 'x'.repeat(b.maxValueChars + 1)
  assert.deepEqual(walkResponseSlotTokens('', { long }, {}).truncation, {
    ceiling: 'max_value_chars',
    path: 'long',
  })
  assert.equal(walkResponseSlotTokens(long, undefined, {}).truncation?.path, '$body')
})

test('(a) stored slot gone + clipped walk -> SLOT_WALK_TRUNCATED, never "not emitted"', () => {
  const clipped = infer(
    { data: { other: 1 }, blob: nest(PATCH_RETEST_SLOT_WALK_BUDGETS.maxDepth + 2, ORIGINAL) },
    origSlot('data.token'),
  )
  assert.equal(clipped.failClosed?.errorCode, 'SLOT_WALK_TRUNCATED')
  assert.equal(clipped.emitted.includes(CAP), false)
  // Clean twin: the same omission with a fully walked response is a proven non-emission.
  const complete = infer({ data: { other: 1 } }, origSlot('data.token'))
  assert.equal(complete.failClosed, null)
  assert.deepEqual(complete.emitted, [])
})

test('(a) no stored slot + digest only beyond the depth ceiling -> SLOT_WALK_TRUNCATED', () => {
  const res = infer(nest(PATCH_RETEST_SLOT_WALK_BUDGETS.maxDepth + 1, ORIGINAL), new Map())
  assert.equal(res.failClosed?.errorCode, 'SLOT_WALK_TRUNCATED')
  assert.match(res.failClosed?.reason ?? '', /max_depth/)
  assert.equal(res.emitted.includes(CAP), false)
})

test('(a) clipped producer walk fails the probe hop replay inconclusive through executeHopTargets', async () => {
  const deep = nest(PATCH_RETEST_SLOT_WALK_BUDGETS.maxDepth + 1, ORIGINAL)
  const exchange = {
    exchangeId: 'ex-1',
    status: 200,
    body: JSON.stringify(deep),
    respHeaders: { 'content-type': 'application/json' },
    pathAndQuery: '/session',
  } as unknown as BrokerExchangeResult
  const scope = {
    s: {
      ctx: { broker: { executeHttp: async () => exchange }, grant: {} },
      origSlotsByEdge: new Map(),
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
    acc: { entries: [], replayedExchangeIds: [], reboundValueDigests: {} },
  } as unknown as HopReplayScope
  const target = {
    req: { origin: 'http://127.0.0.1:9', method: 'POST', pathAndQuery: '/session' },
    originalStatus: 200,
    arm: 'probe',
    persona: null,
    bodyUnsealed: false,
    injectedDigests: [],
  } as const
  const run = await executeHopTargets(scope, [
    {
      ...target,
      req: {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...target.req,
      },
      injectedDigests: [],
    },
  ])
  assert.equal(run.failure?.outcome, 'inconclusive')
  assert.equal(run.failure?.errorCode, 'SLOT_WALK_TRUNCATED')
  assert.equal(run.hopEmittedAll.size, 0)
})

for (const literal of ['***', 'redacted', 'REDACTED']) {
  test(`(b) literal ${JSON.stringify(literal)} is a fresh value, not a guessed redaction`, () => {
    const viaSlot = infer({ token: literal }, origSlot('token'))
    assert.equal(viaSlot.failClosed, null)
    assert.deepEqual(viaSlot.emitted, [CAP])
    assert.equal(viaSlot.reboundByEdge.get(EDGE_KEY)?.freshValue, literal)
    // No stored slot, no digest: the capability-slot-name match rebinds the literal rather than sanitizing it.
    const edge: CausalEdgeBinding = {
      kind: 'value_binding',
      fromHopId: 'hop-1',
      toHopId: 'hop-2',
      capabilityHandle: CAP,
    }
    const viaName = infer({ token: literal }, new Map(), edge)
    assert.deepEqual(viaName.emitted, [CAP])
    assert.equal(viaName.reboundByEdge.get(EDGE_KEY)?.freshValue, literal)
  })
}

for (const marker of ['[redacted]', '[REDACTED]', `[redacted:${CAP}]`]) {
  test(`(c) attested host scrub marker ${marker} is still a withheld value`, () => {
    const viaSlot = infer({ token: marker }, origSlot('token'))
    assert.equal(viaSlot.failClosed, null)
    assert.deepEqual(viaSlot.emitted, [])
    const edge: CausalEdgeBinding = {
      kind: 'value_binding',
      fromHopId: 'hop-1',
      toHopId: 'hop-2',
      capabilityHandle: CAP,
    }
    const viaName = infer({ token: marker }, new Map(), edge)
    assert.deepEqual(viaName.emitted, [])
  })
}
