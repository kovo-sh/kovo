/**
 * @kernel
 * FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: raw host-clock orderings migrated onto `kernel/support/host-order.ts`.
 *   1. composite `async_pivot_binding` (`async_job`): a readback follows its trigger only when the trigger's span
 *      completed strictly before the readback was sent; a readback straddling every trigger fails closed.
 *   2. economic conservation window (`checkConservationWindow`): a cited action sharing its untimed stamp with the
 *      baseline or the final readback has no order, so the window is refused. Straddling, malformed and mixed spans:
 *      `conservation-window-completion-straddle.test.ts`.
 *   3. `xff_ratelimit_bypass`: its Tier-1 oracle is deleted, so no order of its sequence confirms.
 * Each fix has a straddle FP pin (confirmed on the raw-stamp rule before the fix) and a clean positive twin; untimed
 * pairs keep their legacy stamp order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { verifyCausalEdge } from '../src/server/kernel/receipts/composite-receipt-3.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import type { HRec } from '../src/server/kernel/oracles/family-1.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { assertXffCaseUnconfirmable } from './helpers/unregistered-xff-pointer.ts'

type Span = { readonly startedAt?: number; readonly endedAt?: number }
type CausalArgs = Parameters<typeof verifyCausalEdge>

// --- 1. async_job readback vs trigger ------------------------------------------------------------------------------

const CID = 'job-7f3a91c2'
const T0 = 1_796_000_000_000
const actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  auth: 'bearer',
  sameSite: null,
}
const asyncEntry = (
  id: string,
  method: string,
  pq: string,
  status: number,
  json: unknown,
  ts: number | undefined,
  span: Span,
) => ({
  exchangeId: id,
  ...(ts === undefined ? {} : { timestampMs: ts }),
  ...span,
  correlationIds: [CID],
  actorPersona: 'member_a',
  step: {
    id,
    arm: 'probe',
    method,
    route: pq,
    pathAndQuery: pq,
    status,
    json,
    body: JSON.stringify(json),
    actor,
  },
})
const hop = (hopId: string, exchangeIds: string[]) => ({
  hopId,
  surface: 'async_job',
  target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/jobs' },
  exchangeIds,
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'Async export job.',
  producedCapabilities: [],
  consumedCapabilities: [],
})

/** One `async_job` edge: trigger `t1` (POST 202) in `h1`, readback `r1` (GET 200) in `h2`. */
function asyncJobEdge(trigger: Span & { ts?: number }, readback: Span & { ts?: number }) {
  const t = asyncEntry('t1', 'POST', '/api/jobs', 202, { jobId: CID }, trigger.ts, trigger)
  const r = asyncEntry(
    'r1',
    'GET',
    `/api/jobs/${CID}`,
    200,
    { jobId: CID, state: 'done' },
    readback.ts,
    readback,
  )
  const idx = {
    entriesById: new Map([
      ['t1', t],
      ['r1', r],
    ]),
    tracesById: new Map(),
    oobById: new Map(),
    pollsById: new Map(),
  }
  const edge = {
    kind: 'async_pivot_binding',
    fromHopId: 'h1',
    toHopId: 'h2',
    correlationId: CID,
    channel: 'async_job',
  }
  const args = [
    { edgeIndex: 0, kind: 'async_pivot_binding', fromHopId: 'h1', toHopId: 'h2' },
    edge,
    hop('h1', ['t1']),
    hop('h2', ['r1']),
    idx,
    new Set<string>(),
    new Set<string>(),
    {},
    { terminalImpact: { terminalHopId: 'h3' } },
    {},
  ] as unknown as CausalArgs
  return verifyCausalEdge(...args)
}

describe('async_job readback is ordered after its trigger in host order', () => {
  it('rejects a readback sent while its trigger was still in flight (straddle FP)', () => {
    // Raw send stamps order the pair (1200 > 1000), but the trigger completed at 1400, after the readback was sent.
    const res = asyncJobEdge(
      { ts: T0 + 1000, startedAt: T0 + 1000, endedAt: T0 + 1400 },
      { ts: T0 + 1200, startedAt: T0 + 1200, endedAt: T0 + 1300 },
    )
    assert.equal(res.verified, false, res.reason)
    assert.match(res.reason, /did not follow trigger/)
  })

  it('rejects an overlapping pair whose spans share only an equal stamp (no strict order)', () => {
    const res = asyncJobEdge(
      { ts: T0 + 1000, startedAt: T0 + 1000, endedAt: T0 + 1200 },
      { ts: T0 + 1200, startedAt: T0 + 1200, endedAt: T0 + 1300 },
    )
    assert.equal(res.verified, false, res.reason)
  })

  it('fails closed on a spanned trigger against an unstamped readback, and on a malformed span', () => {
    const mixed = asyncJobEdge(
      { ts: T0 + 1000, startedAt: T0 + 1000, endedAt: T0 + 1100 },
      { ts: T0 + 1500 },
    )
    assert.equal(mixed.verified, false, mixed.reason)
    const malformed = asyncJobEdge(
      { ts: T0 + 1000, startedAt: T0 + 1000, endedAt: T0 + 1100 },
      { ts: T0 + 1500, startedAt: T0 + 1500, endedAt: T0 + 1400 },
    )
    assert.equal(malformed.verified, false, malformed.reason)
  })

  it('clean twin: a readback sent after the trigger completed verifies', () => {
    const res = asyncJobEdge(
      { ts: T0 + 1000, startedAt: T0 + 1000, endedAt: T0 + 1400 },
      { ts: T0 + 1500, startedAt: T0 + 1500, endedAt: T0 + 1600 },
    )
    assert.equal(res.verified, true, res.reason)
    assert.equal(res.evidence?.targetExchangeId, 'r1')
  })

  it('untimed pairs keep the legacy strict stamp order', () => {
    assert.equal(asyncJobEdge({ ts: T0 + 1000 }, { ts: T0 + 1200 }).verified, true)
    assert.equal(asyncJobEdge({ ts: T0 + 1000 }, { ts: T0 + 1000 }).verified, false)
    assert.equal(asyncJobEdge({ ts: T0 + 1200 }, { ts: T0 + 1000 }).verified, false)
  })
})

// --- 2. economic conservation window --------------------------------------------------------------------------------

describe('the conservation window gives an equal untimed stamp no order', () => {
  const rec = (id: string, method: string, sent: number): HRec => ({
    id,
    method,
    route: '/api/orders/1',
    pathAndQuery: '/api/orders/1',
    actorId: 'member_a',
    status: 200,
    timestampMs: T0 + sent,
    hostSignature: `host-sig-${id}`,
  })
  const windowWithActionAt = (sent: number) =>
    checkConservationWindow({
      verifySignature: () => true,
      baselineReadback: rec('v-base', 'GET', 400),
      actions: [rec('v-pay-1', 'POST', 500), rec('v-pay-2', 'POST', sent)],
      finalReadback: rec('v-fin', 'GET', 600),
    })

  it('an untimed cited action concurrent with the baseline or the final readback fails closed', () => {
    assert.equal(windowWithActionAt(400), 'action_precedes_baseline_readback')
    assert.equal(windowWithActionAt(600), 'final_readback_precedes_actions')
  })

  it('clean twin: a cited action strictly inside the window passes', () => {
    assert.equal(windowWithActionAt(550), null)
  })
})

// --- 3. xff_ratelimit_bypass sequence --------------------------------------------------------------------------------

const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const xffEx = (
  id: string,
  sent: number,
  remaining: number,
  o: Record<string, unknown> = {},
) => ({
  hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
  origin: 'https://api.example.test',
  method: 'POST',
  path: '/v1/auth/login',
  status: 200,
  ts: NOW_MS + sent,
  actor: 'anon',
  credentialFingerprint: 'a'.repeat(64),
  requestBodyHash: '1'.repeat(32),
  egressIp: '93.184.216.10',
  requestHeaders: { 'content-type': 'application/json' },
  responseHeaders: { RateLimit: `limit=100, remaining=${remaining}, reset=60` },
  ...o,
})
const spoof = { 'content-type': 'application/json', 'X-Forwarded-For': '198.51.100.42' }
const span = (sent: number, done: number) => ({ startedAt: NOW_MS + sent, endedAt: NOW_MS + done })

/** baseline 99/98/97, spoofed 99, follow-up 98, control 96; `spans` (by role) layers host spans over the send stamps. */
function xffInput(
  spans: Partial<Record<'b1' | 'b2' | 'b3' | 's1' | 's2' | 'c1', Span>> = {},
){
  return {
    baseline: [
      xffEx('b1', 0, 99, spans.b1),
      xffEx('b2', 500, 98, spans.b2),
      xffEx('b3', 1000, 97, spans.b3),
    ],
    spoofed: xffEx('s1', 1500, 99, { requestHeaders: spoof, ...spans.s1 }),
    spoofedFollowUp: xffEx('s2', 2000, 98, { requestHeaders: spoof, ...spans.s2 }),
    postSpoofControl: xffEx('c1', 2500, 96, spans.c1),
  }
}
const serialSpans = {
  b1: span(0, 100),
  b2: span(500, 600),
  b3: span(1000, 1100),
  s1: span(1500, 1600),
  s2: span(2000, 2100),
  c1: span(2500, 2600),
}

describe('xff_ratelimit_bypass: no order of the probe sequence confirms', () => {
  it('untimed send stamps, serial host spans and a concurrent baseline all reach no verdict', () => {
    assertXffCaseUnconfirmable(xffInput(), 'untimed')
    assertXffCaseUnconfirmable(xffInput(serialSpans), 'serial spans')
    assertXffCaseUnconfirmable(xffInput({ ...serialSpans, b3: span(1000, 1700) }), 'concurrent')
  })
})
