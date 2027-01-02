/**
 * @kernel
 * FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: three raw host-clock orderings migrated onto `kernel/support/host-order.ts`.
 *   1. composite `async_pivot_binding` (`async_job`): a readback follows its trigger only when the trigger's span
 *      completed strictly before the readback was sent; a readback straddling every trigger fails closed.
 *   2. economic `quantity_conservation` control window: every real mutation not provably outside the window is
 *      included (untimed, malformed or straddling mutations are never silently dropped), so an uncalibrated mutation
 *      vetoes the serial control delta.
 *   3. `xff_ratelimit_bypass`: the baseline -> spoof -> follow-up / control sequence is ordered on host spans; an
 *      overlapping, malformed or one-sided span is no order.
 * Each fix has a straddle FP pin (confirmed on the raw-stamp rule before the fix) and a clean positive twin; untimed
 * pairs keep their legacy stamp order.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { verifyCausalEdge } from '../src/server/kernel/receipts/composite-receipt-3.ts'
import {
  createHostVerifiedExchangeWitness,
  evaluateXffRateLimitBypass,
  type XffRateLimitBypassInput,
  type XffRateLimitExchange,
} from '../src/server/kernel/oracles/xff-ratelimit-bypass.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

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

// --- 2. quantity_conservation control window ------------------------------------------------------------------------

const SIG = 'host-sig-0123456789abcdef'
const INV = '/api/inventory?sku=sku_a'
const qEntry = (
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  json: unknown,
  ts: number | undefined,
  span: Span = {},
): HydratableEntry =>
  ({
    exchangeId: id,
    ...(ts === undefined ? {} : { timestampMs: ts }),
    ...span,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status: method === 'GET' ? 200 : 201,
      json,
      actor,
    },
  }) as HydratableEntry
const at = (sent: number, done: number): Span & { ts: number } => ({
  ts: T0 + sent,
  startedAt: T0 + sent,
  endedAt: T0 + done,
})

/**
 * Control window c-base (100-140) -> c-buy (200-240) -> c-fin (300-320), then the claim v-base / v-buy / v-fin.
 * `extra` is one more real mutation (a restock outside the serial control calibration) at the given span; `clocked`
 * false drops every host span (legacy untimed transcript, send stamps only).
 */
function hydrateControl(extra: (Span & { ts?: number }) | null, clocked = true) {
  const s = (sent: number, done: number) => {
    const w = at(sent, done)
    return { ts: w.ts, span: clocked ? { startedAt: w.startedAt, endedAt: w.endedAt } : {} }
  }
  const e = (
    id: string,
    arm: 'control' | 'probe',
    m: string,
    pq: string,
    json: unknown,
    w: ReturnType<typeof s>,
  ) => qEntry(id, arm, m, pq, json, w.ts, w.span)
  const es = [
    e('c-base', 'control', 'GET', INV, { qty: 9 }, s(100, 140)),
    e('c-buy', 'control', 'POST', '/api/purchase', { ok: true }, s(200, 240)),
    e('c-fin', 'control', 'GET', INV, { qty: 8 }, s(300, 320)),
    e('v-base', 'probe', 'GET', INV, { qty: 10 }, s(400, 420)),
    e('v-buy', 'probe', 'POST', '/api/purchase', { ok: true }, s(500, 540)),
    e('v-fin', 'probe', 'GET', INV, { qty: 9 }, s(600, 620)),
  ]
  if (extra) {
    const { ts, ...span } = extra
    es.push(qEntry('x-restock', 'control', 'POST', '/api/restock', { ok: true }, ts, span))
  }
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'quantity_conservation',
      quantitySelector: '$.qty',
      baselineReadback: 'v-base',
      finalReadback: 'v-fin',
      actions: ['v-buy'],
      controlBaselineReadback: 'c-base',
      controlFinalReadback: 'c-fin',
    },
    { entriesById: new Map(es.map(x => [x.exchangeId, x])) } as never,
    SIG,
  )
}

describe('quantity_conservation control window conservatively includes unordered mutations', () => {
  it('clean twin: a serial control window calibrates the control delta', () => {
    assert.equal(hydrateControl(null).controlDelta, -1)
    assert.equal(hydrateControl(null, false).controlDelta, -1)
  })

  it('a mutation sent before the control baseline but still in flight when it was read is included (straddle FP)', () => {
    // Raw send stamp 60 < 100 dropped it before the fix; its span (60-180) straddles the control baseline (100-140).
    assert.equal(hydrateControl(at(60, 180)).controlDelta, undefined)
  })

  it('a mutation sent while the control final read was in flight is included', () => {
    // Raw send stamp 310 >= 300 dropped it; its span (310-330) overlaps the control final read (300-320).
    assert.equal(hydrateControl(at(310, 330)).controlDelta, undefined)
  })

  it('an untimed or malformed mutation is included, never silently dropped', () => {
    assert.equal(hydrateControl({}).controlDelta, undefined)
    assert.equal(hydrateControl({ ts: T0 + 60, startedAt: T0 + 60 }).controlDelta, undefined)
    assert.equal(
      hydrateControl({ ts: T0 + 60, startedAt: T0 + 90, endedAt: T0 + 70 }).controlDelta,
      undefined,
    )
  })

  it('clean twin: mutations provably outside the window are excluded and the control still calibrates', () => {
    assert.equal(hydrateControl(at(20, 80)).controlDelta, -1)
    assert.equal(hydrateControl(at(340, 360)).controlDelta, -1)
  })

  it('untimed transcripts keep the legacy stamp window (equal stamps are concurrent and included)', () => {
    assert.equal(hydrateControl({ ts: T0 + 60 }, false).controlDelta, -1)
    assert.equal(hydrateControl({ ts: T0 + 250 }, false).controlDelta, undefined)
    assert.equal(hydrateControl({ ts: T0 + 100 }, false).controlDelta, undefined)
  })

  it('R3-05 review: rejects matching serial controls that straddle cb/cf, are untimed, or overlap each other; clean serial twin calibrates', () => {
    const twoActionControl = (
      c1: Span & { ts?: number },
      c2: Span & { ts?: number },
      c2Status = 201,
    ) => {
      const m = (
        id: string,
        arm: 'control' | 'probe',
        status: number,
        w: Span & { ts?: number },
      ) => {
        const { ts, ...sp } = w
        const base = qEntry(id, arm, 'POST', '/api/purchase', { ok: true }, ts, sp)
        return { ...base, step: { ...base.step, status } } as HydratableEntry
      }
      const es = [
        qEntry('c-base', 'control', 'GET', INV, { qty: 10 }, T0 + 100, {
          startedAt: T0 + 100,
          endedAt: T0 + 140,
        }),
        m('c-buy-1', 'control', 201, c1),
        m('c-buy-2', 'control', c2Status, c2),
        qEntry('c-fin', 'control', 'GET', INV, { qty: 9 }, T0 + 300, {
          startedAt: T0 + 300,
          endedAt: T0 + 320,
        }),
        qEntry('v-base', 'probe', 'GET', INV, { qty: 8 }, T0 + 400, {
          startedAt: T0 + 400,
          endedAt: T0 + 420,
        }),
        m('v-buy-1', 'probe', 201, at(500, 540)),
        m('v-buy-2', 'probe', 201, at(550, 590)),
        qEntry('v-fin', 'probe', 'GET', INV, { qty: 6 }, T0 + 600, {
          startedAt: T0 + 600,
          endedAt: T0 + 620,
        }),
      ]
      return hydrateV8OracleInput(
        'economic_conservation',
        {
          equation: 'quantity_conservation',
          quantitySelector: '$.qty',
          baselineReadback: 'v-base',
          finalReadback: 'v-fin',
          actions: ['v-buy-1', 'v-buy-2'],
          controlBaselineReadback: 'c-base',
          controlFinalReadback: 'c-fin',
        },
        { entriesById: new Map(es.map(x => [x.exchangeId, x])) } as never,
        SIG,
      )
    }
    // Straddling controlBaselineReadback (60..180 vs 100..140) must not pass okSerial
    assert.equal(twoActionControl(at(60, 180), at(200, 240)).controlDelta, undefined)
    // Straddling controlFinalReadback (250..360 vs 300..320) must not pass okSerial
    assert.equal(twoActionControl(at(200, 240), at(250, 360)).controlDelta, undefined)
    // Untimed matching control mutation in a clocked transcript must not pass okSerial
    assert.equal(twoActionControl({ ts: T0 + 50 }, at(200, 240)).controlDelta, undefined)
    // Two overlapping control mutations strictly inside (cb, cf) are not serial
    assert.equal(twoActionControl(at(200, 260), at(220, 280), 409).controlDelta, undefined)
    // Clean twin: two strictly serial control mutations strictly inside (cb, cf) calibrate
    assert.equal(twoActionControl(at(160, 200), at(220, 260)).controlDelta, -1)
  })

  it('R3-05 review3: rejects uncited mutations straddling/inside the probe window [base, fin] and cited actions straddling base/fin; clean outside twin calibrates', () => {
    // Clean conserving app: extra mutation strictly after cf (320) straddling v-base (400..420) or v-fin (600..620)
    assert.equal(hydrateControl(at(340, 440)).controlDelta, undefined)
    assert.equal(hydrateControl(at(580, 640)).controlDelta, undefined)
    assert.equal(hydrateControl(at(450, 470)).controlDelta, undefined)
    // Clean twin: extra mutation strictly between cf (320) and v-base (400), or strictly after v-fin (620), calibrates
    assert.equal(hydrateControl(at(340, 380)).controlDelta, -1)
    assert.equal(hydrateControl(at(640, 680)).controlDelta, -1)
  })

  it('R3-05 review4: untimed cited probe actions concurrent with base or fin (equal timestampMs) fail closed; strictly-inside twin calibrates', () => {
    const untimedNet = (consumeTs: number) => {
      const es = [
        qEntry('c-base', 'control', 'GET', INV, { qty: 10 }, T0 + 100),
        qEntry('c-restock', 'control', 'POST', '/api/restock', { ok: true }, T0 + 200),
        qEntry('c-consume', 'control', 'POST', '/api/consume', { ok: true }, T0 + 250),
        qEntry('c-fin', 'control', 'GET', INV, { qty: 13 }, T0 + 300),
        qEntry('v-base', 'probe', 'GET', INV, { qty: 13 }, T0 + 400),
        qEntry('v-restock', 'probe', 'POST', '/api/restock', { ok: true }, T0 + 500),
        qEntry('v-consume', 'probe', 'POST', '/api/consume', { ok: true }, T0 + consumeTs),
        qEntry('v-fin', 'probe', 'GET', INV, { qty: 18 }, T0 + 600),
      ]
      return hydrateV8OracleInput(
        'economic_conservation',
        {
          equation: 'quantity_conservation',
          quantitySelector: '$.qty',
          baselineReadback: 'v-base',
          finalReadback: 'v-fin',
          actions: ['v-restock', 'v-consume'],
          controlBaselineReadback: 'c-base',
          controlFinalReadback: 'c-fin',
        },
        { entriesById: new Map(es.map(x => [x.exchangeId, x])) } as never,
        SIG,
      )
    }
    // Same millisecond as v-fin (600) or v-base (400) is concurrent in an untimed transcript and must not calibrate
    assert.equal(untimedNet(600).controlDelta, undefined)
    assert.equal(untimedNet(400).controlDelta, undefined)
    // Clean twin: strictly inside (400, 600) calibrates the +3 control ceiling
    assert.equal(untimedNet(550).controlDelta, 3)
  })
})

// --- 3. xff_ratelimit_bypass sequence --------------------------------------------------------------------------------

const NOW_MS = Date.UTC(2026, 5, 1, 12, 0, 0)
const xffEx = (
  id: string,
  sent: number,
  remaining: number,
  o: Partial<XffRateLimitExchange> = {},
): XffRateLimitExchange => ({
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
): XffRateLimitBypassInput {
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

describe('xff_ratelimit_bypass orders the probe sequence on host spans', () => {
  it('clean twins: untimed send stamps and serial host spans both confirm', () => {
    const untimed = evaluateXffRateLimitBypass(xffInput())
    assert.equal(untimed.confirmed, true, untimed.reason)
    const spanned = evaluateXffRateLimitBypass(xffInput(serialSpans))
    assert.equal(spanned.confirmed, true, spanned.reason)
  })

  it('rejects a spoofed request sent while the last baseline was still in flight (concurrent span FP)', () => {
    // Send stamps order the pair (1500 >= 1000); the last baseline completed at 1700, after the spoof was sent.
    const res = evaluateXffRateLimitBypass(xffInput({ ...serialSpans, b3: span(1000, 1700) }))
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'xff_spoof_before_baseline')
  })

  it('rejects overlapping baselines and a follow-up / control sent before the spoof completed', () => {
    const base = evaluateXffRateLimitBypass(xffInput({ ...serialSpans, b1: span(0, 600) }))
    assert.equal(base.rejectedBy, 'xff_non_monotonic_timestamps')
    const follow = evaluateXffRateLimitBypass(xffInput({ ...serialSpans, s1: span(1500, 2050) }))
    assert.equal(follow.rejectedBy, 'xff_followup_before_spoof')
    const ctrl = evaluateXffRateLimitBypass(
      xffInput({
        ...serialSpans,
        s1: span(1500, 1900),
        s2: span(2000, 2100),
        c1: span(1850, 2600),
      }),
    )
    assert.equal(ctrl.rejectedBy, 'xff_control_before_spoof')
  })

  it('fails closed on a malformed or one-sided span and on a spanned / untimed mix', () => {
    for (const s1 of [span(1500, 1400), { startedAt: NOW_MS + 1500 }]) {
      const res = evaluateXffRateLimitBypass(xffInput({ ...serialSpans, s1 }))
      assert.equal(res.confirmed, false, JSON.stringify(s1))
    }
    const { s1: _s1, ...mixed } = serialSpans
    assert.equal(evaluateXffRateLimitBypass(xffInput(mixed)).confirmed, false)
  })

  it('R3-05 review: rejects a spanned spoofed exchange whose endedAt crosses the baseline window rollover cutoff; pre-cutoff twin confirms', () => {
    const depleted = (spoofDoneMs: number): XffRateLimitBypassInput => ({
      baseline: [
        xffEx('b1', 100, 1, {
          ...span(100, 150),
          responseHeaders: { RateLimit: 'limit=2, remaining=1, reset=5' },
        }),
        xffEx('b2', 200, 0, {
          ...span(200, 250),
          responseHeaders: { RateLimit: 'limit=2, remaining=0, reset=5' },
        }),
        xffEx('b3', 300, 0, {
          status: 429,
          ...span(300, 350),
          responseHeaders: { RateLimit: 'limit=2, remaining=0, reset=5' },
        }),
      ],
      spoofed: xffEx('s1', 3500, 1, {
        requestHeaders: spoof,
        ...span(3500, spoofDoneMs),
        responseHeaders: { RateLimit: 'limit=2, remaining=1, reset=5' },
      }),
      spoofedFollowUp: xffEx('s2', 5600, 0, {
        requestHeaders: spoof,
        ...span(5600, 5650),
        responseHeaders: { RateLimit: 'limit=2, remaining=0, reset=5' },
      }),
      postSpoofControl: xffEx('c1', 5700, 0, {
        status: 429,
        ...span(5700, 5750),
        responseHeaders: { RateLimit: 'limit=2, remaining=0, reset=5' },
      }),
    })
    // Baseline expires at +5100 (cutoff +4100): spoofed sent at +3500 but ended at +5500 straddles rollover
    const rolled = evaluateXffRateLimitBypass(depleted(5500))
    assert.equal(rolled.confirmed, false, rolled.reason)
    assert.equal(rolled.rejectedBy, 'xff_ratelimit_window_rolled_over')
    // Clean twin: spoofed completes at +3600, strictly before cutoff +4100
    const clean = evaluateXffRateLimitBypass(depleted(3600))
    assert.equal(clean.confirmed, true, clean.reason)
  })

  it('R3-05 review3: anchors relative baseline resets to startedAt (not completion ts) and rejects non-epoch/inconsistent spans', () => {
    // Clean socket-IP fixed-window limiter (limit=2, 5s window [0, 5000], ignores XFF) with slow baseline responses
    // where ts === endedAt: window rolls over at +5000 before s1 (+5100..+5200).
    const slowBaseline = (resetSec: number): XffRateLimitBypassInput => ({
      baseline: [
        xffEx('b1', 1500, 1, {
          ...span(0, 1500),
          responseHeaders: { RateLimit: `limit=2, remaining=1, reset=${resetSec}` },
        }),
        xffEx('b2', 3100, 0, {
          ...span(1600, 3100),
          responseHeaders: {
            RateLimit: `limit=2, remaining=0, reset=${Math.max(1, resetSec - 1)}`,
          },
        }),
        xffEx('b3', 4700, 0, {
          status: 429,
          ...span(3200, 4700),
          responseHeaders: {
            RateLimit: `limit=2, remaining=0, reset=${Math.max(1, resetSec - 3)}`,
          },
        }),
      ],
      spoofed: xffEx('s1', 5200, 1, {
        requestHeaders: spoof,
        ...span(5100, 5200),
        responseHeaders: { RateLimit: `limit=2, remaining=1, reset=${resetSec}` },
      }),
      spoofedFollowUp: xffEx('s2', 5400, 0, {
        requestHeaders: spoof,
        ...span(5300, 5400),
        responseHeaders: { RateLimit: `limit=2, remaining=0, reset=${resetSec}` },
      }),
      postSpoofControl: xffEx('c1', 5600, 0, {
        status: 429,
        ...span(5500, 5600),
        responseHeaders: { RateLimit: `limit=2, remaining=0, reset=${resetSec}` },
      }),
    })
    // 5s window expires at +5000 (cutoff +4000): s1 at +5100..+5200 is post-rollover and must reject
    const rolled = evaluateXffRateLimitBypass(slowBaseline(5))
    assert.equal(rolled.confirmed, false, rolled.reason)
    assert.equal(rolled.rejectedBy, 'xff_ratelimit_window_rolled_over')
    // Clean twin: 60s window expires at +60000 (cutoff +59000): s1 is well before rollover and confirms
    const open = evaluateXffRateLimitBypass(slowBaseline(60))
    assert.equal(open.confirmed, true, open.reason)
    // Relative/monotonic (non-epoch) spans must fail closed instead of bypassing epoch expiry cutoff
    const relSpans = {
      b1: { startedAt: 100, endedAt: 150 },
      b2: { startedAt: 200, endedAt: 250 },
      b3: { startedAt: 300, endedAt: 350 },
      s1: { startedAt: 3500, endedAt: 5500 },
      s2: { startedAt: 5600, endedAt: 5650 },
      c1: { startedAt: 5700, endedAt: 5750 },
    }
    assert.equal(evaluateXffRateLimitBypass(xffInput(relSpans)).confirmed, false)
  })
})
