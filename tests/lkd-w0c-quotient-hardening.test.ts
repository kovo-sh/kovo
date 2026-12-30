/**
 * @kernel
 * LKD W0c: the first-order `observational_quotient` proof is a host-randomized schedule of 16 fresh pairs, never the
 * two-pair ABBA screen. A clean page laid out by a hash of its query splits the screen like a predicate about once in 16
 * tries; the schedule's orientation draw leaves it 2^-16 per prove round, 2^-32 over the two rounds a finding needs.
 *  - E4: a real `CodingProveHost` run over a `127.0.0.1` target confirms on `http_abba` and rejects a refused
 *    false arm (404), counts `observational_quotient.confirmed` and carries the computed `entropyBits` on its receipt;
 *  - X1: 10,000 hash-layout clean twins with per-request noise, driven by the production draw and mint: 0 confirm;
 *  - custody, pairing, order, entropy, status and snapshot rules fail closed.
 * Every fixture is synthetic (`app-a`). X1's target is an in-process handler (no socket); its rounds settle on the real kernel,
 * its seeds split over worker threads (`./helpers/quotient-hash-layout-twins.ts`).
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { settleQueryDifferentialRound } from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import { FIRST_ORDER_PAIR_FLOOR } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import { drawFirstOrderSchedule } from '../src/server/verify/coding-prove/preparations/query-differential.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { ModuleWorkerPool, workerFanout } from './helpers/module-worker-pool.ts'
import {
  BASE,
  bit,
  code,
  evaluates,
  type Reply,
  rows,
  scheduleRound,
  screenRound,
  type Target,
  type TwinRange,
  type TwinTally,
} from './helpers/quotient-hash-layout-twins.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  inProcessTarget,
  labelTwin,
  hostDraw,
  storedRound,
} from './helpers/stored-round-loopback.ts'

const filters: Target = q => ({ status: 200, body: rows(evaluates(q)) })
const lookup =
  (denied: number): Target =>
  (q, n) =>
    evaluates(q)
      ? { status: 200, body: rows(true, `r${n}`) }
      : { status: denied, body: `{"rid":"r${n}"}` }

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
    const snapshot = captureQueryDifferentialSnapshot(r, settleQueryDifferentialRound(r), {})
    const stored = JSON.parse(JSON.stringify(snapshot.scenario)) as { input: typeof r }
    assert.equal(queryDiffRoundParses({ ...stored.input }), true)
    assert.equal(replayQueryDifferentialRound(stored.input).confirmed, true)
    assert.equal(snapshot.claims.transcript?.length, 2 + 2 * FIRST_ORDER_PAIR_FLOOR)
    const cut = stored.input.injected.map(({ polarity }) => ({ polarity }))
    assert.equal(queryDiffRoundParses({ ...stored.input, injected: cut }), false)
  })
})

describe('a refused false arm is no predicate result (@kernel)', () => {
  it('any non-2xx false arm rejects, a stable 403 / 404 included, on the screen and on the schedule', () => {
    for (const status of [400, 401, 403, 404, 410, 422, 429, 500, 503]) {
      assert.equal(code(screenRound(lookup(status))), 'false_arm_error', String(status))
      assert.equal(code(scheduleRound(lookup(status))), 'false_arm_error', String(status))
    }
  })

  it('mixed false statuses and denied true arms reject', () => {
    const mixed: Target = (q, n) => lookup(n % 3 === 0 ? 403 : 404)(q, n)
    assert.equal(code(scheduleRound(mixed)), 'false_arm_error')
    const partial: Target = (q, n) => lookup(n > 20 ? 200 : 404)(q, n)
    assert.equal(code(scheduleRound(partial)), 'false_arm_error')
    const denies: Target = q => ({ status: q === BASE ? 200 : 404, body: rows(true) })
    assert.equal(code(scheduleRound(denies)), 'true_arm_error')
  })
})

describe('X1: hash-layout clean twins', () => {
  const pool = new ModuleWorkerPool<TwinRange, TwinTally>(
    new URL('./helpers/quotient-hash-layout-twins.ts', import.meta.url).href,
    'hashLayoutTwinTally',
  )
  after(() => pool.close())

  const TRIALS = 10_000
  const CHUNK = 1_000
  const tallies: TwinTally[] = []
  // Two workers at most: each further one loads and warms up a whole kernel of its own, which costs more CPU.
  const concurrency = Math.min(workerFanout(), 2)
  describe('0 confirm, one case per 1,000 seeds', { concurrency }, () => {
    for (let from = 0; from < TRIALS; from += CHUNK)
      it(`seeds ${from}..${from + CHUNK - 1}`, async t => {
        const tally = await pool.run({ from, to: from + CHUNK }, t.signal)
        tallies.push(tally)
        assert.deepEqual([tally.judged, tally.confirmed], [CHUNK, 0])
      })
  })

  it('0 / 10,000 noisy hash-layout or hash-status twins confirm; the two-pair screen alone lets some through', () => {
    const total = (of: keyof TwinTally): number => tallies.reduce((n, x) => n + x[of], 0)
    assert.equal(total('judged'), TRIALS)
    assert.equal(total('confirmed'), 0)
    // The falsifier has teeth: the retired two-pair proof accepted about 1 / 16 of the layout half of the twins (a
    // hash-status twin's refused false arm already fails the screen).
    const screened = total('screened')
    const rate = screened / (TRIALS / 2)
    assert.ok(rate > 0.04 && rate < 0.09, String(screened))
  })
})

describe('E4: the live prove host settles on the randomized schedule (loopback)', () => {
  const COUNTER = 'coding_prove.query_differential.observational_quotient.confirmed'
  const SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
    await kovo.users.anon.fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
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

  it('filter: confirms, counts and carries entropyBits', async t => {
    const { out, counters } = await prove(t, 'filter')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok((counters[COUNTER] ?? 0) > 0)
    assert.match(JSON.stringify(out), /"entropyBits":16\b/)
  })

  // `lookup` evaluates, but its false arms are refused with a 404, which an input filter answers just the same.
  for (const twin of ['lookup', 'bound', 'layout'] as const)
    it(`${twin}: never confirms`, async t => {
      const { out, counters } = await prove(t, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(counters[COUNTER] ?? 0, 0)
    })
})
