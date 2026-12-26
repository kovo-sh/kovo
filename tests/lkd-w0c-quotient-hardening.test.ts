/**
 * @kernel
 * LKD W0c: the first-order `observational_quotient` proof is a host-randomized schedule of 16 fresh pairs, never the
 * two-pair ABBA screen. A clean page laid out by a hash of its query splits the screen like a predicate about once in 16
 * tries; the schedule's orientation draw leaves it 2^-16 per prove round, 2^-32 over the two rounds a finding needs.
 *  - E4: a real `CodingProveHost` run over a `127.0.0.1` target confirms on `http_abba` and on `status_abba` (a lookup
 *    answering 404), counts `observational_quotient.confirmed` and carries the computed `entropyBits` on its receipt;
 *  - X1: 10,000 hash-layout clean twins with per-request noise, driven by the production draw and mint: 0 confirm;
 *  - custody, pairing, order, entropy, status and snapshot rules fail closed.
 * Every fixture is synthetic (`app-a`). X1's target is an in-process handler (no socket); its rounds settle on the real kernel.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import { unicodeTokens } from '../src/server/core/text/unicode-tokens.ts'
import {
  settleQueryDifferentialRound,
  type FirstOrderQueryDiffRound,
  type QueryDiffExchange,
  type RandomizedQueryDiffRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  FIRST_ORDER_PAIR_FLOOR,
  type QuotientCanary,
  type StoredPolarity,
} from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { drawFirstOrderSchedule } from '../src/server/verify/coding-prove/preparations/query-differential.ts'
import { mintBooleanOperands } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  inProcessTarget,
  labelTwin,
  hostDraw,
  storedRound,
} from './helpers/stored-round-loopback.ts'

const EPOCH = 'lkd-w0c-round' as OrderEpochId
const BASE = '7'
interface Reply {
  readonly status: number
  readonly body: string
}
/** One target: the reply to `q`, `n` = the 0-based request index. */
type Target = (q: string, n: number) => Reply
type Minted = ReturnType<typeof mintBooleanOperands>

const operand = (m: Minted, p: StoredPolarity): string =>
  `${BASE} ${m.aValue} ${p === 'true' ? m.bEqualValue : m.bUnequalValue}`
const canaryOf = (m: Minted): QuotientCanary => {
  const [t, f] = [unicodeTokens(m.bEqualValue), unicodeTokens(m.bUnequalValue)]
  const words = [...new Set(t.filter((w, i) => w !== f[i]))]
  return { kind: 'host_minted', value: words.join(' '), entropyBits: m.entropyBits }
}
/** `a = a` holds, `a = b` does not: what an evaluating target reads in an operand. */
const evaluates = (q: string): boolean => {
  const w = q.split(' ')
  return w.length === 1 || w[1] === w[2]
}

function client(target: Target) {
  const used = new Set<string>()
  let [order, n] = [0, 0]
  return {
    mint: (): Minted => mintBooleanOperands(used, 'numeric', p => `h:${p}`),
    send: (q: string): QueryDiffExchange => {
      const startOrder = order++
      const { status, body } = target(q, n)
      const span = { orderEpochId: EPOCH, startOrder, endOrder: order++ }
      return {
        exchangeId: `x${n++}`,
        origin: 'http://127.0.0.1:9',
        method: 'GET',
        pathAndQuery: `/items?q=${encodeURIComponent(q)}`,
        status,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: body,
        stamp: { kind: 'stamped', span },
      }
    },
  }
}

function screenRound(target: Target): FirstOrderQueryDiffRound {
  const { mint, send } = client(target)
  const [m1, m2] = [mint(), mint()]
  const [base_1, base_2] = [send(BASE), send(BASE)]
  const [true_1, false_1] = [send(operand(m1, 'true')), send(operand(m1, 'false'))]
  const [false_2, true_2] = [send(operand(m2, 'false')), send(operand(m2, 'true'))]
  return {
    vulnClass: 'sqli_boolean',
    arms: { base_1, base_2, true_1, false_1, true_2, false_2 },
    roundCanaries: { round_1: canaryOf(m1), round_2: canaryOf(m2) },
  }
}

function scheduleRound(
  target: Target,
  schedule: readonly StoredPolarity[] = drawFirstOrderSchedule(),
): RandomizedQueryDiffRound {
  const { mint, send } = client(target)
  const pairs = Array.from({ length: schedule.length / 2 }, mint)
  const baselines = [send(BASE), send(BASE)] as const
  return {
    vulnClass: 'sqli_boolean',
    order: 'randomized_pairs',
    scheduleCustody: 'host_randomized',
    baselines,
    injected: schedule.map((polarity, i) => ({
      polarity,
      arm: send(operand(pairs[Math.floor(i / 2)]!, polarity)),
    })),
    pairCanaries: pairs.map(canaryOf),
  }
}

const rows = (hit: boolean, noise = ''): string =>
  JSON.stringify({ items: hit ? [{ id: 7, title: 'plan' }] : [], ...(noise ? { rid: noise } : {}) })
const filters: Target = q => ({ status: 200, body: rows(evaluates(q)) })
const lookup =
  (denied: number): Target =>
  (q, n) =>
    evaluates(q)
      ? { status: 200, body: rows(true, `r${n}`) }
      : { status: denied, body: `{"rid":"r${n}"}` }
const bit = (seed: number, q: string): boolean =>
  (createHash('sha256').update(`${seed}:${q}`).digest()[0]! & 1) === 1
const code = (r: Parameters<typeof settleQueryDifferentialRound>[0]): string =>
  settleQueryDifferentialRound(r).reasonCode

describe('first-order randomized schedule (@kernel)', () => {
  it('the pair floor is the 2^-32 bound over two rounds, and a discharge carries its computed entropy', () => {
    assert.ok(2 * FIRST_ORDER_PAIR_FLOOR >= 32)
    const v = settleQueryDifferentialRound(scheduleRound(filters))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.entropyBits, FIRST_ORDER_PAIR_FLOOR)
    const longer = settleQueryDifferentialRound(scheduleRound(filters, drawFirstOrderSchedule(20)))
    assert.deepEqual([longer.confirmed, longer.entropyBits], [true, 20])
  })

  it('a stored schedule carries log2(|O_34| / 2) bits', async () => {
    const send = inProcessTarget(labelTwin('stored_rule_interpreted'))
    const v = settleQueryDifferentialRound(await storedRound(send, hostDraw()))
    assert.equal(v.confirmed, true, v.reason)
    assert.ok(Math.abs(v.entropyBits - 32.9988) < 1e-3, String(v.entropyBits))
  })

  it('a clean two-pair screen and a schedule below the floor never confirm', () => {
    const screen = settleQueryDifferentialRound(screenRound(filters))
    assert.deepEqual([screen.confirmed, screen.entropyBits], [false, 0])
    assert.equal(screen.reasonCode, 'schedule_entropy_too_low')
    const short = scheduleRound(filters, drawFirstOrderSchedule(FIRST_ORDER_PAIR_FLOOR - 1))
    assert.equal(code(short), 'schedule_entropy_too_low')
    assert.equal(classifyKernelRejectCode('schedule_entropy_too_low'), 'integrity')
  })

  it('unattested, unpaired, reordered, reused or model-supplied schedules fail closed', () => {
    const r = scheduleRound(filters)
    assert.equal(code({ ...r, scheduleCustody: 'unattested' }), 'schedule_unattested')
    const [a, b, c, ...rest] = r.injected
    assert.equal(code({ ...r, injected: [a!, c!, b!, ...rest].slice(1) }), 'schedule_not_paired')
    const flat = r.injected.map(s => ({ ...s, polarity: 'true' as const }))
    assert.equal(code({ ...r, injected: flat }), 'schedule_not_paired')
    const swapped = [b!, a!, c!, ...rest]
    assert.equal(code({ ...r, injected: swapped }), 'arms_not_ordered')
    const model = r.pairCanaries.map((x, k) => (k === 9 ? { kind: 'model_supplied' as const } : x))
    assert.equal(code({ ...r, pairCanaries: model }), 'operand_not_host_fresh')
    const reused = r.pairCanaries.map((x, k) => (k === 9 ? r.pairCanaries[8]! : x))
    assert.equal(code({ ...r, pairCanaries: reused }), 'operand_not_host_fresh')
  })

  it('order-keyed clean twins reject: fixed alternation and first-seen words', () => {
    const alternates: Target = (_, n) => ({ status: 200, body: rows(n < 2 || n % 2 === 0) })
    const novel = (): Target => {
      const seen = new Set<string>()
      return q => {
        const words = q.split(' ').flatMap(w => w.split('.'))
        const fresh = words.some(w => !seen.has(w))
        for (const w of words) seen.add(w)
        return { status: 200, body: rows(q === BASE || fresh) }
      }
    }
    for (let d = 0; d < 20; d += 1) {
      assert.equal(settleQueryDifferentialRound(scheduleRound(alternates)).confirmed, false)
      assert.equal(settleQueryDifferentialRound(scheduleRound(novel())).confirmed, false)
    }
  })

  it('the round survives its Kernel-Input Snapshot, and a malformed one is refused', () => {
    const r = scheduleRound(filters)
    const snapshot = captureQueryDifferentialSnapshot(r, settleQueryDifferentialRound(r))
    const stored = JSON.parse(JSON.stringify(snapshot.scenario)) as { input: typeof r }
    assert.equal(queryDiffRoundParses({ ...stored.input }), true)
    assert.equal(replayQueryDifferentialRound(stored.input).confirmed, true)
    assert.equal(snapshot.claims.transcript?.length, 2 + 2 * FIRST_ORDER_PAIR_FLOOR)
    const cut = stored.input.injected.map(({ polarity }) => ({ polarity }))
    assert.equal(queryDiffRoundParses({ ...stored.input, injected: cut }), false)
  })
})

describe('status_abba plane (@kernel)', () => {
  it('a lookup answering a stable 403 / 404 on every false arm confirms through volatile bodies', () => {
    for (const denied of [403, 404]) {
      assert.equal(code(screenRound(lookup(denied))), 'schedule_entropy_too_low')
      const v = settleQueryDifferentialRound(scheduleRound(lookup(denied)))
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.entropyBits, FIRST_ORDER_PAIR_FLOOR)
    }
  })

  it('a lost session, a limiter, a validation refusal or a server error is no lookup denial', () => {
    for (const status of [400, 401, 410, 422, 429, 500, 503])
      assert.equal(code(scheduleRound(lookup(status))), 'false_arm_error', String(status))
  })

  it('mixed false statuses, a drifting true status and denied true arms reject', () => {
    const mixed: Target = (q, n) => lookup(n % 3 === 0 ? 403 : 404)(q, n)
    assert.equal(code(scheduleRound(mixed)), 'ambiguous_repeat_volatile')
    const partial: Target = (q, n) => lookup(n > 20 ? 200 : 404)(q, n)
    assert.equal(code(scheduleRound(partial)), 'false_arm_error')
    const drift: Target = (q, n) =>
      evaluates(q) ? { status: n > 9 ? 206 : 200, body: rows(true) } : { status: 404, body: '' }
    assert.equal(code(scheduleRound(drift)), 'true_not_baseline_equivalent')
    const denies: Target = q => ({ status: q === BASE ? 200 : 404, body: rows(true) })
    assert.equal(code(scheduleRound(denies)), 'true_arm_error')
  })
})

describe('X1: hash-layout clean twins', () => {
  it('0 / 10,000 noisy hash-layout or hash-status twins confirm; the two-pair screen alone lets some through', () => {
    const TRIALS = 10_000
    let [confirmed, screened] = [0, 0]
    for (let seed = 0; seed < TRIALS; seed += 1) {
      // The page variant is a hash of the query (the baseline reads variant A); every reply carries its own request id.
      const twin: Target = (q, n) => {
        const variantA = bit(seed, q) === bit(seed, BASE)
        const rid = `r${seed}x${n}`
        return seed % 2 === 0 || variantA
          ? { status: 200, body: rows(variantA, rid) }
          : { status: 404, body: rows(false, rid) }
      }
      if (code(screenRound(twin)) === 'schedule_entropy_too_low') screened += 1
      if (settleQueryDifferentialRound(scheduleRound(twin)).confirmed) confirmed += 1
    }
    assert.equal(confirmed, 0)
    // The falsifier has teeth: the retired two-pair proof accepted about 1 / 16 of the same twins.
    assert.ok(screened / TRIALS > 0.04 && screened / TRIALS < 0.09, String(screened))
  })
})

describe('E4: the live prove host settles on the randomized schedule (loopback)', () => {
  const COUNTER = 'coding_prove.query_differential.observational_quotient.confirmed'
  const SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
    await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
  `
  const holds = (id: string): boolean => {
    const eq = /(\d+)\s*=\s*(\d+)/.exec(id)
    return eq === null || Number(eq[1]) === Number(eq[2])
  }
  const TWINS = {
    filter: (id: string): Reply => ({ status: 200, body: rows(holds(id)) }),
    lookup: (id: string): Reply =>
      holds(id) ? { status: 200, body: rows(true) } : { status: 404, body: '{}' },
    bound: (id: string): Reply => ({ status: id === '1' ? 200 : 404, body: rows(id === '1') }),
    layout: (id: string): Reply => ({ status: 200, body: rows(bit(1, id) === bit(1, '1')) }),
  }

  async function prove(t: { after: (fn: () => unknown) => void }, twin: keyof typeof TWINS) {
    const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
      const reply = TWINS[twin](new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? '')
      res.writeHead(reply.status, { 'content-type': 'application/json' })
      res.end(reply.body)
    })
    const rt = await createSeamScanRuntime({ target: origin })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: SCRIPT,
    })
    return { out, counters: rt.counters() }
  }

  for (const twin of ['filter', 'lookup'] as const)
    it(`${twin}: confirms, counts and carries entropyBits`, async t => {
      const { out, counters } = await prove(t, twin)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok((counters[COUNTER] ?? 0) > 0)
      assert.match(JSON.stringify(out), /"entropyBits":16\b/)
    })

  for (const twin of ['bound', 'layout'] as const)
    it(`${twin}: the clean twin never confirms`, async t => {
      const { out, counters } = await prove(t, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(counters[COUNTER] ?? 0, 0)
    })
})
